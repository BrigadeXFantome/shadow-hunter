#!/usr/bin/env python3
"""ADR-0002 scope resolver with per-root modes, DNS pinning, and fail-closed checks."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

import idna

from ephemeral_attestation import (
    AUTO_APPROVED_LABEL,
    DEFAULT_ATTESTATION_TTL_SECONDS,
    AttestationResult,
    EphemeralAttestationVerifier,
    _as_utc,
    _coerce_tier,
    verify_ephemeral_attestation,
)


SCOPE_POLICY_VERSION = "1"
DEFAULT_SCOPE_MODE = "active"
SCOPE_MODES = frozenset({"active", "passive", "contextual", "out"})
MODE_RANK = {"active": 0, "passive": 1, "contextual": 2, "out": 3}
_NO_EVIDENCE = object()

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

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
RootSpec = Union[str, Mapping[str, Any], "ScopeRoot"]


class ScopeResolutionError(ValueError):
    """Typed invalid scope root or configuration error."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def _root_value(value: Any) -> Any:
    if isinstance(value, ScopeRoot):
        return value.value
    if isinstance(value, Mapping):
        return value.get("value")
    return value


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


def canonical_host(value: Any) -> str:
    """Return canonical ASCII hostname or compressed IP, or an empty string."""
    raw = _extract_host(value)
    if not raw:
        return ""
    raw = raw.lower()
    if raw.endswith("."):
        raw = raw[:-1]
    if not raw or raw.endswith(".") or "%" in raw:
        return ""
    try:
        return ipaddress.ip_address(raw).compressed
    except ValueError:
        pass
    try:
        return idna.encode(raw, std3_rules=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError, ValueError):
        return ""


def host(value: Any) -> str:
    """Compatibility alias for :func:`canonical_host`."""
    return canonical_host(value)


_canonical_hostname = canonical_host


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
    effective = _effective_ip(address)
    return any(
        effective.version == network.version and effective in network
        for network in networks
    )


def _ip_excluded_reason(address: IPAddress) -> str:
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


def _network_subnet_of(network: IPNetwork, parent: IPNetwork) -> bool:
    if network.version != parent.version:
        return False
    if isinstance(network, ipaddress.IPv4Network) and isinstance(
        parent, ipaddress.IPv4Network
    ):
        return network.subnet_of(parent)
    if isinstance(network, ipaddress.IPv6Network) and isinstance(
        parent, ipaddress.IPv6Network
    ):
        return network.subnet_of(parent)
    return False


def _network_excluded_reason(network: IPNetwork) -> str:
    for sample_addr in (
        network.network_address,
        _effective_ip(network.network_address),
    ):
        reason = _ip_excluded_reason(sample_addr)
        if reason in (
            "metadata",
            "loopback",
            "link_local",
            "unspecified",
            "multicast",
            "broadcast",
        ):
            return reason
    for special in _METADATA_NETWORKS + _BROADCAST_NETWORKS:
        if network.version == special.version and network.overlaps(special):
            return _ip_excluded_reason(special.network_address)
    if network.version == 4 and network.is_loopback:
        return "loopback"
    if network.version == 4 and network.is_link_local:
        return "link_local"
    if network.version == 4 and network.is_unspecified:
        return "unspecified"
    if network.version == 4 and network.is_multicast:
        return "multicast"
    for private in _PRIVATE_NETWORKS:
        if network.version == private.version and network.overlaps(private):
            return "private"
    return ""


def canonical_root(value: Any) -> str:
    """Canonicalize a scope root (hostname, wildcard, IP, or CIDR)."""
    value = _root_value(value)
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if text.startswith("*."):
        suffix = canonical_host(text[2:])
        return f"*.{suffix}" if suffix else ""
    if "://" not in text and "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
            return str(network)
        except ValueError:
            pass
    return canonical_host(text)


def port(value: Any) -> Optional[int]:
    try:
        text = str(value).strip()
        if "://" not in text:
            text = f"//{text}"
        return urlparse(text).port
    except (TypeError, ValueError):
        return None


def is_ip(value: Any) -> bool:
    return _parse_ip(value) is not None


def registrable_domain(value: Any) -> str:
    """Return a conservative eTLD+1 candidate without external dependencies."""
    normalized = canonical_host(value)
    if not normalized or is_ip(normalized):
        return normalized
    labels = [label for label in normalized.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    suffix = ".".join(labels[-2:])
    if suffix in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix


@dataclass(frozen=True)
class ScopeRoot:
    """A canonical scope root and its ADR-0002 mode."""

    value: str
    mode: str = DEFAULT_SCOPE_MODE
    ephemeral: bool = False
    notes: str = ""

    def __post_init__(self) -> None:
        canonical = canonical_root(self.value)
        if not canonical:
            raise ScopeResolutionError(
                "scope_invalid", f"invalid scope root {self.value!r}"
            )
        if not isinstance(self.mode, str) or self.mode not in SCOPE_MODES:
            raise ScopeResolutionError(
                "scope_invalid", f"unsupported scope mode {self.mode!r}"
            )
        if not isinstance(self.ephemeral, bool):
            raise ScopeResolutionError(
                "scope_invalid", "scope root ephemeral must be a boolean"
            )
        if not isinstance(self.notes, str):
            raise ScopeResolutionError("scope_invalid", "scope root notes must be a string")
        object.__setattr__(self, "value", canonical)

    @classmethod
    def parse(
        cls,
        raw: RootSpec,
        *,
        default_mode: str = DEFAULT_SCOPE_MODE,
    ) -> "ScopeRoot":
        if isinstance(raw, cls):
            return raw
        if isinstance(raw, Mapping):
            allowed = {"value", "mode", "ephemeral", "notes"}
            unknown = set(raw) - allowed
            if unknown:
                raise ScopeResolutionError(
                    "scope_invalid",
                    f"scope root has unknown keys: {sorted(unknown)}",
                )
            value = raw.get("value")
            mode = raw.get("mode", default_mode)
            ephemeral = raw.get("ephemeral", False)
            notes = raw.get("notes", "")
        elif isinstance(raw, str):
            value = raw
            mode = default_mode
            ephemeral = False
            notes = ""
        else:
            raise ScopeResolutionError(
                "scope_invalid", f"unsupported scope root type {type(raw).__name__}"
            )
        if not isinstance(value, str):
            raise ScopeResolutionError("scope_invalid", "scope root value must be a string")
        if not isinstance(mode, str):
            raise ScopeResolutionError("scope_invalid", "scope root mode must be a string")
        return cls(value=value, mode=mode, ephemeral=ephemeral, notes=notes)

    @property
    def kind(self) -> str:
        return _root_parts(self.value)[0]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "value": self.value,
            "mode": self.mode,
            "ephemeral": bool(self.ephemeral),
            "notes": self.notes,
        }


def _root_parts(root: Any) -> Tuple[str, Any]:
    root = _root_value(root)
    text = str(root or "")
    if "/" in text:
        try:
            return "cidr", ipaddress.ip_network(text, strict=False)
        except ValueError:
            pass
    address = _parse_ip(text)
    if address is not None:
        return "ip", address
    if text.startswith("*."):
        return "wildcard", text[2:]
    return "hostname", text


def _root_matches(
    canonical: str,
    target_ip: Optional[IPAddress],
    root: Any,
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


def _root_matches_network(root: Any, network: IPNetwork) -> bool:
    kind, value = _root_parts(root)
    if kind == "cidr":
        return network.version == value.version and network.overlaps(value)
    if kind == "ip":
        return _effective_ip(value) in network if network.version == value.version else False
    return False


def _match_specificity(
    canonical: str,
    target_ip: Optional[IPAddress],
    root: Any,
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


def _network_match_specificity(root: Any, network: IPNetwork) -> Optional[Tuple[int, int]]:
    kind, value = _root_parts(root)
    if kind == "cidr":
        if network.version == value.version and network.subnet_of(value):
            return (4, int(value.prefixlen))
        return None
    return None


def _is_explicit_host_root(canonical: str, roots: Sequence[Any]) -> bool:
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
    scope: Optional[Sequence[Any]] = None,
    include_subdomains: bool = True,
    excluded: Optional[Sequence[Any]] = None,
) -> Tuple[List[str], List[str], List[str]]:
    """Infer active roots, exclusions, and quarantined hosts."""
    del include_subdomains
    target_host = canonical_host(target)
    active: List[str] = []
    explicit = False
    for item in scope or []:
        value = _root_value(item)
        if value is None or not str(value).strip():
            continue
        explicit = True
        root = canonical_root(value)
        if root and root not in active:
            active.append(root)
    if not active and not explicit and target_host:
        active = [target_host]

    excluded_roots: List[str] = []
    for item in excluded or []:
        value = _root_value(item)
        if value is None or not str(value).strip():
            continue
        root = canonical_root(value)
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


def host_in_scope(target: Any, scope: Sequence[Any]) -> bool:
    roots = []
    for item in scope:
        root = canonical_root(item)
        if root:
            roots.append(root)
    if not roots:
        return False
    value = canonical_host(target)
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
        canonical = canonical_host(item)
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


def _decision_digest(payload: Mapping[str, Any]) -> str:
    data = {key: value for key, value in payload.items() if key != "fingerprint"}
    canonical = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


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
    attestation: Any = None
    ephemeral: bool = False
    labels: List[str] = field(default_factory=list)
    authorization_id: str = ""
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", _decision_digest(self.to_dict()))

    @property
    def label(self) -> str:
        if AUTO_APPROVED_LABEL in self.labels:
            return AUTO_APPROVED_LABEL
        return self.labels[0] if self.labels else ""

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
            "attestation": self.attestation,
            "ephemeral": bool(self.ephemeral),
            "labels": list(self.labels),
            "authorization_id": self.authorization_id,
            "fingerprint": self.fingerprint,
        }


def _mandate_value(mandate: Any, key: str, default: Any = None) -> Any:
    if mandate is None:
        return default
    if isinstance(mandate, Mapping):
        return mandate.get(key, default)
    return getattr(mandate, key, default)


def _policy_value(policy: Any, key: str, default: Any = None) -> Any:
    if policy is None:
        return default
    if isinstance(policy, Mapping):
        return policy.get(key, default)
    return getattr(policy, key, default)


def _roots_from_mandate(mandate: Any, default_mode: str) -> List[ScopeRoot]:
    raw_roots = _mandate_value(mandate, "scope_roots")
    if raw_roots is None:
        raw_roots = _mandate_value(mandate, "roots")
    if raw_roots is None:
        raw_roots = _mandate_value(mandate, "scope", [])
    if isinstance(raw_roots, (str, Mapping)):
        raw_roots = [raw_roots]
    roots: List[ScopeRoot] = []
    for raw in raw_roots or []:
        roots.append(ScopeRoot.parse(raw, default_mode=default_mode))
    return roots


def _policy_excluded(policy: Any) -> List[ScopeRoot]:
    raw: Any = None
    for key in ("excluded", "excluded_roots", "scope_excluded"):
        value = _policy_value(policy, key)
        if value is not None:
            raw = value
            break
    if raw is None:
        return []
    if isinstance(raw, (str, Mapping)):
        raw = [raw]
    roots: List[ScopeRoot] = []
    for item in raw or []:
        value = _root_value(item)
        if value is None or not str(value).strip():
            continue
        roots.append(ScopeRoot.parse(value, default_mode="active"))
    return roots


def _mandate_excluded(mandate: Any) -> List[ScopeRoot]:
    if mandate is None:
        return []
    raw = _mandate_value(mandate, "scope_exclusions", [])
    if isinstance(raw, (str, Mapping)):
        raw = [raw]
    roots: List[ScopeRoot] = []
    for item in raw or []:
        value = _root_value(item)
        if value is None or not str(value).strip():
            continue
        try:
            roots.append(ScopeRoot.parse(value, default_mode="active"))
        except ScopeResolutionError:
            continue
    return roots


def _snapshot_mandate(mandate: Any) -> Optional[Dict[str, Any]]:
    if mandate is None:
        return None
    snapshot: Dict[str, Any] = {}
    for key in ("mandate_id", "mission_id", "nonce", "expires_at"):
        value = _mandate_value(mandate, key)
        if value is not None:
            snapshot[key] = value
    raw_roots = _mandate_value(mandate, "scope_roots")
    if isinstance(raw_roots, (list, tuple)):
        snapshot["scope_roots"] = [
            dict(item) if isinstance(item, Mapping) else item
            for item in raw_roots
        ]
    elif raw_roots is not None:
        snapshot["scope_roots"] = raw_roots
    return snapshot or None


class ScopeResolver:
    """Stateful fail-closed scope resolver with per-host DNS pinning."""

    def __init__(
        self,
        roots: Optional[Sequence[RootSpec]] = None,
        *,
        scope: Optional[Sequence[RootSpec]] = None,
        excluded: Optional[Sequence[RootSpec]] = None,
        mode: str = DEFAULT_SCOPE_MODE,
        resolver: Optional[Callable[[str], Any]] = None,
        policy_version: str = SCOPE_POLICY_VERSION,
        epoch: int = 0,
        target: Any = None,
        pinned_ips: Optional[Sequence[str]] = None,
        cname_chain: Optional[Sequence[str]] = None,
        allow_unresolved: bool = False,
        mandate: Any = None,
        attestation: Any = None,
        attestation_verifier: Optional[Any] = None,
        machine_reader: Optional[Callable[[str], Any]] = None,
        dns_txt_reader: Optional[Callable[[str], Any]] = None,
        http_header_reader: Optional[Callable[[str], Any]] = None,
        attestation_ttl_seconds: Optional[float] = None,
    ):
        raw_roots = roots if roots is not None else scope
        if raw_roots is None:
            raw_roots = []
        if isinstance(raw_roots, (str, Mapping, ScopeRoot)):
            raw_roots = [raw_roots]
        self.mode = str(mode or DEFAULT_SCOPE_MODE)
        self._default_mode = (
            self.mode if self.mode in SCOPE_MODES else DEFAULT_SCOPE_MODE
        )
        self.roots: List[ScopeRoot] = []
        for raw in raw_roots:
            if isinstance(raw, str) and not raw.strip():
                continue
            if isinstance(raw, ScopeRoot):
                self.roots.append(raw)
            else:
                self.roots.append(
                    ScopeRoot.parse(raw, default_mode=self._default_mode)
                )
        self.excluded_roots: List[ScopeRoot] = []
        for raw in excluded or []:
            value = _root_value(raw)
            if value is None or not str(value).strip():
                continue
            self.excluded_roots.append(
                ScopeRoot.parse(value, default_mode="active")
            )
        self.resolver = resolver
        self.policy_version = str(policy_version or SCOPE_POLICY_VERSION)
        self.epoch = int(epoch or 0)
        self.target = canonical_host(target) if target is not None else ""
        self.allow_unresolved = bool(allow_unresolved)
        self.resolution_error = ""
        self.last_decision: Optional[ScopeDecision] = None
        self.matched_root = ""
        self.pinned_ips: List[str] = []
        self.cname_chain: List[str] = []
        self.resolved = False
        self.machine_reader = machine_reader
        self.dns_txt_reader = dns_txt_reader
        self.http_header_reader = http_header_reader
        self.attestation_ttl_seconds = (
            DEFAULT_ATTESTATION_TTL_SECONDS
            if attestation_ttl_seconds is None
            else attestation_ttl_seconds
        )
        selected_attestation = (
            attestation_verifier if attestation_verifier is not None else attestation
        )
        if selected_attestation is None and (
            machine_reader is not None
            or dns_txt_reader is not None
            or http_header_reader is not None
            or attestation_ttl_seconds is not None
        ):
            selected_attestation = EphemeralAttestationVerifier(
                machine_reader=machine_reader,
                dns_txt_reader=dns_txt_reader,
                http_header_reader=http_header_reader,
                ttl_seconds=self.attestation_ttl_seconds,
            )
        self.attestation = selected_attestation
        self._bound_mandate = _snapshot_mandate(mandate)
        self._pins: Dict[str, List[str]] = {}
        self._cnames: Dict[str, List[str]] = {}
        self._pending_pins: List[str] = [
            str(item) for item in (pinned_ips or [])
        ]
        self._pending_cnames: List[str] = [
            str(item) for item in (cname_chain or [])
        ]
        if self.target:
            if self._pending_pins:
                self._pins[self.target] = list(self._pending_pins)
                self.pinned_ips = list(self._pending_pins)
            if self._pending_cnames:
                normalized = [
                    canonical_host(item)
                    for item in self._pending_cnames
                    if canonical_host(item)
                ]
                self._cnames[self.target] = normalized
                self.cname_chain = list(normalized)
        self._contextual_events: Dict[str, Dict[str, Any]] = {}

    @classmethod
    def from_mandate(
        cls,
        mandate: Any,
        *,
        policy: Any = None,
        resolver: Optional[Callable[[str], Any]] = None,
        excluded: Optional[Sequence[RootSpec]] = None,
        target: Any = None,
        pinned_ips: Optional[Sequence[str]] = None,
        cname_chain: Optional[Sequence[str]] = None,
        allow_unresolved: bool = False,
        mode: str = DEFAULT_SCOPE_MODE,
        attestation: Any = None,
        attestation_verifier: Optional[Any] = None,
        machine_reader: Optional[Callable[[str], Any]] = None,
        dns_txt_reader: Optional[Callable[[str], Any]] = None,
        http_header_reader: Optional[Callable[[str], Any]] = None,
        attestation_ttl_seconds: Optional[float] = None,
    ) -> "ScopeResolver":
        roots = _roots_from_mandate(mandate, mode)
        policy_excluded = _policy_excluded(policy)
        mandate_excluded = _mandate_excluded(mandate)
        raw_excluded: List[RootSpec] = []
        for item in (
            list(excluded or [])
            + [root.value for root in policy_excluded]
            + [root.value for root in mandate_excluded]
        ):
            raw_excluded.append(item)
        policy_version = (
            _policy_value(policy, "policy_version")
            or _policy_value(policy, "version")
            or _mandate_value(mandate, "policy_version")
            or SCOPE_POLICY_VERSION
        )
        epoch = _policy_value(policy, "epoch", 0)
        return cls(
            roots=roots,
            excluded=raw_excluded,
            mode=mode,
            resolver=resolver,
            policy_version=str(policy_version),
            epoch=int(epoch or 0),
            target=target,
            pinned_ips=pinned_ips,
            cname_chain=cname_chain,
            allow_unresolved=allow_unresolved,
            mandate=mandate,
            attestation=attestation,
            attestation_verifier=attestation_verifier,
            machine_reader=machine_reader,
            dns_txt_reader=dns_txt_reader,
            http_header_reader=http_header_reader,
            attestation_ttl_seconds=attestation_ttl_seconds,
        )

    def _deny(
        self,
        *,
        canonical: str,
        matched_root: str = "",
        mode: Optional[str] = None,
        reason_code: str,
        reason: str,
        excluded_reason: str = "",
        cname_chain: Optional[Sequence[str]] = None,
        resolved: bool = False,
        pinned_ips: Optional[Sequence[str]] = None,
        policy_version: Optional[str] = None,
        epoch: Optional[int] = None,
        ephemeral: bool = False,
        attestation: Any = None,
        labels: Optional[Sequence[str]] = None,
        authorization_id: str = "",
    ) -> ScopeDecision:
        decision = ScopeDecision(
            allowed=False,
            mode=self.mode if mode is None else mode,
            matched_root=matched_root,
            canonical_host=canonical,
            pinned_ips=list(pinned_ips or []),
            reason_code=reason_code,
            reason=reason,
            excluded_reason=excluded_reason,
            policy_version=self.policy_version if policy_version is None else policy_version,
            epoch=int(self.epoch if epoch is None else epoch),
            cname_chain=list(cname_chain or []),
            resolved=bool(resolved),
            ephemeral=bool(ephemeral),
            attestation=attestation,
            labels=list(labels or []),
            authorization_id=authorization_id,
        )
        self.last_decision = decision
        return decision

    def authorize_contextual(
        self,
        target: Any,
        *,
        authorization_id: str = "",
        action: str = "",
        expires_at: Optional[float] = None,
    ) -> str:
        canonical = canonical_host(target)
        if not canonical:
            raise ScopeResolutionError("scope_unresolved", "invalid contextual target")
        event_id = authorization_id or f"ctx:{canonical}:{len(self._contextual_events) + 1}"
        self._contextual_events[canonical] = {
            "authorization_id": event_id,
            "action": str(action or "").upper(),
            "expires_at": expires_at,
        }
        return event_id

    authorize = authorize_contextual
    grant_contextual = authorize_contextual

    def _contextual_event(
        self,
        canonical: str,
        action: str,
        now: Any = None,
    ) -> Optional[Dict[str, Any]]:
        event = self._contextual_events.get(canonical)
        if event is None:
            for event_target, candidate in self._contextual_events.items():
                if event_target and (
                    canonical == event_target
                    or canonical.endswith(f".{event_target}")
                ):
                    event = candidate
                    break
        if event is None:
            return None
        expected = str(event.get("action") or "").upper()
        if expected and action and expected not in (action.upper(), "*"):
            return None
        expires_at = event.get("expires_at")
        if expires_at is not None and isinstance(now, (int, float)):
            try:
                if float(now) > float(expires_at):
                    return None
            except (TypeError, ValueError):
                return None
        return event

    def _mode_allows(
        self,
        root_mode: str,
        *,
        active: bool,
        authorized: bool,
    ) -> bool:
        if root_mode == "active":
            return True
        if root_mode == "passive":
            return not active
        if root_mode == "contextual":
            return (not active) or bool(authorized)
        return False

    def _mode_reason(self, root_mode: str, *, active: bool, contextual: bool) -> str:
        if root_mode == "out":
            return "out mode denies passive enrichment too"
        if root_mode == "contextual":
            if contextual:
                return "contextual scope requires an explicit authorization event"
            return "contextual scope requires an explicit authorization event"
        if root_mode == "passive" and active:
            return "active action requires active scope mode, got passive"
        return f"scope mode {root_mode!r} does not allow this action"

    def _root_specs_for_mandate(
        self,
        mandate: Any,
        policy: Any,
    ) -> Tuple[List[ScopeRoot], List[ScopeRoot], str, int]:
        if mandate is None:
            return (
                list(self.roots),
                list(self.excluded_roots),
                self.policy_version,
                self.epoch,
            )
        roots = _roots_from_mandate(mandate, self._default_mode)
        excluded = _mandate_excluded(mandate) + _policy_excluded(policy)
        if not excluded:
            excluded = list(self.excluded_roots)
        policy_version = (
            _policy_value(policy, "policy_version")
            or _policy_value(policy, "version")
            or _mandate_value(mandate, "policy_version")
            or self.policy_version
        )
        epoch = _policy_value(policy, "epoch", self.epoch)
        return roots, excluded, str(policy_version), int(epoch or 0)

    def _tier3_attestation(
        self,
        canonical: str,
        mandate: Any,
        now: Any,
        matched_root: ScopeRoot,
        *,
        tier: Optional[int],
        policy_version: str,
        epoch: int,
        attestation: Any = None,
        evidence: Optional[Mapping[str, Any]] = None,
        ttl_seconds: Optional[Any] = None,
        authorization_id: str = "",
        cname_chain: Optional[Sequence[str]] = None,
        pinned_ips: Optional[Sequence[str]] = None,
        resolved: bool = False,
    ) -> Tuple[Optional[AttestationResult], Optional[ScopeDecision]]:
        if tier != 3:
            return None, None
        if not matched_root.ephemeral:
            return None, self._deny(
                canonical=canonical,
                matched_root=matched_root.value,
                mode=matched_root.mode,
                reason_code="attestation_missing",
                reason="Tier 3 requires an ephemeral root declaration (signal 1)",
                cname_chain=cname_chain,
                pinned_ips=pinned_ips,
                resolved=resolved,
                policy_version=policy_version,
                epoch=epoch,
                ephemeral=False,
                authorization_id=authorization_id,
            )
        attestation_mandate = (
            mandate if mandate is not None else self._bound_mandate
        )
        if attestation_mandate is None:
            return None, self._deny(
                canonical=canonical,
                matched_root=matched_root.value,
                mode=matched_root.mode,
                reason_code="attestation_missing",
                reason=(
                    "Tier 3 requires a signed mandate declaration with nonce "
                    "for ephemeral attestation"
                ),
                cname_chain=cname_chain,
                pinned_ips=pinned_ips,
                resolved=resolved,
                policy_version=policy_version,
                epoch=epoch,
                ephemeral=True,
                authorization_id=authorization_id,
            )
        evidence_map: Dict[str, Any] = {}
        if evidence is not None:
            if not isinstance(evidence, Mapping):
                return None, self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="attestation_invalid",
                    reason="attestation evidence must be an object",
                    cname_chain=cname_chain,
                    pinned_ips=pinned_ips,
                    resolved=resolved,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=True,
                    authorization_id=authorization_id,
                )
            evidence_map = dict(evidence)
        selected = self.attestation if attestation is None else attestation
        if (
            isinstance(selected, Mapping)
            and not hasattr(selected, "verify")
            and "verified" not in selected
            and "allowed" not in selected
        ):
            for key in ("machine", "dns_txt", "http_header"):
                if key in selected:
                    evidence_map.setdefault(key, selected[key])
            selected = None
        if selected is None:
            selected = EphemeralAttestationVerifier(
                machine_reader=self.machine_reader,
                dns_txt_reader=self.dns_txt_reader,
                http_header_reader=self.http_header_reader,
                ttl_seconds=self.attestation_ttl_seconds,
            )
        kwargs: Dict[str, Any] = {
            "target": canonical,
            "mandate": attestation_mandate,
            "tier": 3,
            "ephemeral_declared": True,
            "matched_root": matched_root.value,
            "now": now,
        }
        for key in ("machine", "dns_txt", "http_header"):
            if key in evidence_map:
                kwargs[key] = evidence_map[key]
        if ttl_seconds is not None:
            kwargs["ttl_seconds"] = ttl_seconds
        try:
            if isinstance(selected, AttestationResult):
                raw: Any = selected
            elif hasattr(selected, "verify") and callable(selected.verify):
                raw = selected.verify(**kwargs)
            elif callable(selected):
                try:
                    raw = selected(**kwargs)
                except TypeError:
                    raw = selected(canonical, attestation_mandate)
            else:
                raw = verify_ephemeral_attestation(**kwargs)
        except Exception as exc:
            return None, self._deny(
                canonical=canonical,
                matched_root=matched_root.value,
                mode=matched_root.mode,
                reason_code="attestation_invalid",
                reason=f"attestation verifier error: {type(exc).__name__}",
                cname_chain=cname_chain,
                pinned_ips=pinned_ips,
                resolved=resolved,
                policy_version=policy_version,
                epoch=epoch,
                ephemeral=True,
                authorization_id=authorization_id,
            )
        result: AttestationResult
        if isinstance(raw, AttestationResult):
            result = raw
        elif isinstance(raw, Mapping):
            verified = bool(raw.get("verified", raw.get("allowed", False)))
            result = AttestationResult(
                verified=verified,
                reason_code=str(
                    raw.get("reason_code")
                    or (
                        "attestation_verified"
                        if verified
                        else "attestation_invalid"
                    )
                ),
                reason=str(
                    raw.get("reason")
                    or (
                        "ephemeral attestation verified"
                        if verified
                        else "ephemeral attestation failed"
                    )
                ),
                required=bool(raw.get("required", True)),
                label=str(
                    raw.get("label")
                    or (AUTO_APPROVED_LABEL if verified else "")
                ),
                mandate_id=str(
                    raw.get("mandate_id")
                    or _mandate_value(attestation_mandate, "mandate_id", "")
                    or ""
                ),
                nonce=str(
                    raw.get("nonce")
                    or _mandate_value(attestation_mandate, "nonce", "")
                    or ""
                ),
                target=str(raw.get("target") or canonical),
                tier=3,
                signals=list(raw.get("signals") or []),
                evidence=list(raw.get("evidence") or []),
                issued_at=str(raw.get("issued_at") or ""),
                expires_at=str(raw.get("expires_at") or ""),
                mandate_expires_at=str(raw.get("mandate_expires_at") or ""),
                ttl_seconds=float(raw.get("ttl_seconds") or 0.0),
            )
        elif isinstance(raw, bool):
            if raw:
                result = AttestationResult(
                    verified=True,
                    reason_code="attestation_verified",
                    reason="custom ephemeral attestation verifier approved",
                    required=True,
                    label=AUTO_APPROVED_LABEL,
                    mandate_id=str(
                        _mandate_value(attestation_mandate, "mandate_id", "")
                        or ""
                    ),
                    nonce=str(
                        _mandate_value(attestation_mandate, "nonce", "") or ""
                    ),
                    target=canonical,
                    tier=3,
                    signals=[
                        {
                            "type": "mandate_declaration",
                            "mandate_id": str(
                                _mandate_value(
                                    attestation_mandate, "mandate_id", ""
                                )
                                or ""
                            ),
                            "nonce": str(
                                _mandate_value(
                                    attestation_mandate, "nonce", ""
                                )
                                or ""
                            ),
                            "ephemeral": True,
                            "matched_root": matched_root.value,
                        },
                        {"type": "custom"},
                    ],
                    evidence=[{"type": "custom"}],
                )
            else:
                result = AttestationResult(
                    verified=False,
                    reason_code="attestation_invalid",
                    reason="custom ephemeral attestation verifier denied",
                    target=canonical,
                    tier=3,
                )
        else:
            result = AttestationResult(
                verified=False,
                reason_code="attestation_invalid",
                reason="attestation verifier returned an invalid result",
                target=canonical,
                tier=3,
            )
        if result.verified and not result.label:
            result.label = AUTO_APPROVED_LABEL
        if result.verified:
            expected_mandate_id = str(
                _mandate_value(attestation_mandate, "mandate_id", "") or ""
            )
            expected_nonce = str(
                _mandate_value(attestation_mandate, "nonce", "") or ""
            )
            if (
                result.mandate_id
                and expected_mandate_id
                and result.mandate_id != expected_mandate_id
            ):
                code = "attestation_invalid"
                reason = "attestation mandate_id does not match mandate"
            elif (
                result.nonce
                and expected_nonce
                and result.nonce != expected_nonce
            ):
                code = "attestation_invalid"
                reason = "attestation nonce does not match mandate"
            else:
                code = ""
                reason = ""
            if not code and result.expires_at:
                expiry = _as_utc(result.expires_at)
                checked_now = _as_utc(
                    now if now is not None else time.time()
                )
                if expiry is None or checked_now is None:
                    code = "attestation_invalid"
                    reason = "attestation expiry is invalid"
                elif checked_now >= expiry:
                    code = "attestation_invalid"
                    reason = "attestation TTL expired"
            if code:
                return None, self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code=code,
                    reason=reason,
                    cname_chain=cname_chain,
                    pinned_ips=pinned_ips,
                    resolved=resolved,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=True,
                    attestation=result.to_dict(),
                    authorization_id=authorization_id,
                )
        if not result.verified:
            code = (
                result.reason_code
                if result.reason_code in {"attestation_missing", "attestation_invalid"}
                else "attestation_invalid"
            )
            return None, self._deny(
                canonical=canonical,
                matched_root=matched_root.value,
                mode=matched_root.mode,
                reason_code=code,
                reason=result.reason or "ephemeral attestation failed",
                cname_chain=cname_chain,
                pinned_ips=pinned_ips,
                resolved=resolved,
                policy_version=policy_version,
                epoch=epoch,
                ephemeral=True,
                attestation=result.to_dict(),
                authorization_id=authorization_id,
            )
        return result, None

    def resolve(
        self,
        target: Any = None,
        mandate: Any = None,
        policy: Any = None,
        now: Any = None,
        *,
        action: str = "",
        active: Optional[bool] = None,
        tier: Optional[int] = None,
        authorized: bool = False,
        context_authorized: Optional[bool] = None,
        authorization_id: str = "",
        resolver: Optional[Callable[[str], Any]] = None,
        attestation: Any = None,
        attestation_evidence: Optional[Mapping[str, Any]] = None,
        ttl_seconds: Optional[Any] = None,
        machine: Any = _NO_EVIDENCE,
        dns_txt: Any = _NO_EVIDENCE,
        http_header: Any = _NO_EVIDENCE,
    ) -> ScopeDecision:
        raw_target = self.target if target is None else target
        if context_authorized is not None:
            authorized = bool(context_authorized)
        active_action = (
            str(action or "").strip().upper() != "PASSIVE"
            if active is None
            else bool(active)
        )
        canonical = ""
        raw_text = "" if raw_target is None else str(raw_target).strip()
        network_target: Optional[IPNetwork] = None
        if raw_text and "://" not in raw_text and "/" in raw_text:
            try:
                network_target = ipaddress.ip_network(raw_text, strict=False)
            except ValueError:
                network_target = None
        if network_target is not None:
            canonical = str(network_target)
        else:
            canonical = canonical_host(raw_target)
        ip_target = _parse_ip(canonical) if canonical else None
        if any(
            value is not _NO_EVIDENCE
            for value in (machine, dns_txt, http_header)
        ):
            if isinstance(attestation_evidence, Mapping):
                attestation_evidence = dict(attestation_evidence)
            elif attestation_evidence is None:
                attestation_evidence = {}
            if isinstance(attestation_evidence, dict):
                if machine is not _NO_EVIDENCE:
                    attestation_evidence["machine"] = machine
                if dns_txt is not _NO_EVIDENCE:
                    attestation_evidence["dns_txt"] = dns_txt
                if http_header is not _NO_EVIDENCE:
                    attestation_evidence["http_header"] = http_header
        effective_tier: Optional[int] = None
        if tier is not None:
            effective_tier = _coerce_tier(tier)
            if effective_tier is None:
                return self._deny(
                    canonical=canonical,
                    reason_code="scope_invalid",
                    reason=f"invalid action tier {tier!r}",
                    policy_version=self.policy_version,
                    epoch=self.epoch,
                )
        try:
            roots, excluded_roots, policy_version, epoch = (
                self._root_specs_for_mandate(mandate, policy)
            )
        except ScopeResolutionError as exc:
            return self._deny(
                canonical=canonical,
                reason_code=exc.code or "scope_invalid",
                reason=str(exc),
            )
        if self.mode not in SCOPE_MODES:
            return self._deny(
                canonical=canonical,
                reason_code="scope_invalid",
                reason=f"unsupported scope mode {self.mode!r}",
                policy_version=policy_version,
                epoch=epoch,
            )
        if not roots:
            return self._deny(
                canonical=canonical,
                reason_code="scope_unresolved",
                reason="no active scope root is configured",
                policy_version=policy_version,
                epoch=epoch,
            )
        for root in roots:
            if root.mode not in SCOPE_MODES:
                return self._deny(
                    canonical=canonical,
                    mode=root.mode,
                    matched_root=root.value,
                    reason_code="scope_invalid",
                    reason=f"unsupported scope mode {root.mode!r}",
                    policy_version=policy_version,
                    epoch=epoch,
                )
        if not canonical:
            return self._deny(
                canonical=canonical,
                reason_code="scope_unresolved",
                reason="target has no valid canonical host",
                policy_version=policy_version,
                epoch=epoch,
            )
        if canonical.startswith("*.") and ip_target is None:
            return self._deny(
                canonical=canonical,
                reason_code="scope_unresolved",
                reason="target has no valid canonical host",
                policy_version=policy_version,
                epoch=epoch,
            )

        for excluded_root in excluded_roots:
            matched = (
                _root_matches_network(excluded_root.value, network_target)
                if network_target is not None
                else _root_matches(canonical, ip_target, excluded_root.value)
            )
            if matched:
                return self._deny(
                    canonical=canonical,
                    matched_root=excluded_root.value,
                    reason_code="scope_excluded",
                    reason=f"target matches excluded root {excluded_root.value}",
                    excluded_reason="excluded_root",
                    policy_version=policy_version,
                    epoch=epoch,
                )

        if network_target is not None:
            matches: List[Tuple[Tuple[int, int, int], ScopeRoot]] = []
            for root in roots:
                specificity = _network_match_specificity(root.value, network_target)
                if specificity is not None:
                    matches.append(
                        (specificity + (MODE_RANK.get(root.mode, 0),), root)
                    )
            if not matches:
                return self._deny(
                    canonical=canonical,
                    reason_code="scope_denied",
                    reason="target is outside the active scope roots",
                    policy_version=policy_version,
                    epoch=epoch,
                )
            matches.sort(key=lambda item: item[0], reverse=True)
            matched_root = matches[0][1]
            if not self._mode_allows(
                matched_root.mode, active=active_action, authorized=authorized
            ):
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="scope_mode_denied",
                    reason=self._mode_reason(
                        matched_root.mode,
                        active=active_action,
                        contextual=matched_root.mode == "contextual",
                    ),
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=matched_root.ephemeral,
                )
            excluded_reason = _network_excluded_reason(network_target)
            if excluded_reason == "private":
                allowed_private = _root_matches_network(
                    matched_root.value, network_target
                ) is not None and any(
                    _network_subnet_of(network_target, private)
                    and _network_subnet_of(
                        ipaddress.ip_network(matched_root.value, strict=False),
                        private,
                    )
                    for private in _PRIVATE_NETWORKS
                )
                if not allowed_private:
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root.value,
                        mode=matched_root.mode,
                        reason_code="scope_excluded",
                        reason=f"network {network_target} is excluded (private)",
                        excluded_reason="private",
                        resolved=True,
                        policy_version=policy_version,
                        epoch=epoch,
                        ephemeral=matched_root.ephemeral,
                    )
            elif excluded_reason:
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="scope_excluded",
                    reason=f"network {network_target} is excluded ({excluded_reason})",
                    excluded_reason=excluded_reason,
                    resolved=True,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=matched_root.ephemeral,
                )
            pins = [str(network_target)]
            attestation_result, denial = self._tier3_attestation(
                canonical,
                mandate,
                now,
                matched_root,
                tier=effective_tier,
                policy_version=policy_version,
                epoch=epoch,
                attestation=attestation,
                evidence=attestation_evidence,
                ttl_seconds=ttl_seconds,
                pinned_ips=pins,
                resolved=True,
            )
            if denial is not None:
                return denial
            attestation_payload = (
                attestation_result.to_dict()
                if attestation_result is not None
                else None
            )
            labels = (
                [attestation_result.label]
                if attestation_result is not None and attestation_result.label
                else []
            )
            decision = ScopeDecision(
                allowed=True,
                mode=matched_root.mode,
                matched_root=matched_root.value,
                canonical_host=canonical,
                pinned_ips=pins,
                reason_code="scope_allowed",
                reason=f"target matched {matched_root.value}",
                policy_version=policy_version,
                epoch=epoch,
                resolved=True,
                ephemeral=matched_root.ephemeral,
                attestation=attestation_payload,
                labels=labels,
            )
            self.last_decision = decision
            self.matched_root = matched_root.value
            self.pinned_ips = pins
            self.resolved = True
            self.resolution_error = ""
            return decision

        matches_host: List[Tuple[Tuple[int, int, int], ScopeRoot]] = []
        for root in roots:
            specificity = _match_specificity(canonical, ip_target, root.value)
            if specificity is not None:
                matches_host.append(
                    (specificity + (MODE_RANK.get(root.mode, 0),), root)
                )
        if not matches_host:
            return self._deny(
                canonical=canonical,
                reason_code="scope_denied",
                reason="target is outside the active scope roots",
                policy_version=policy_version,
                epoch=epoch,
            )
        matches_host.sort(key=lambda item: item[0], reverse=True)
        matched_root = matches_host[0][1]

        contextual_event = self._contextual_event(
            canonical, str(action or ""), now=now
        )
        effective_authorized = bool(authorized or contextual_event is not None)
        effective_authorization_id = authorization_id
        if contextual_event is not None and not effective_authorization_id:
            effective_authorization_id = str(
                contextual_event.get("authorization_id") or ""
            )
        if not self._mode_allows(
            matched_root.mode,
            active=active_action,
            authorized=effective_authorized,
        ):
            return self._deny(
                canonical=canonical,
                matched_root=matched_root.value,
                mode=matched_root.mode,
                reason_code="scope_mode_denied",
                reason=self._mode_reason(
                    matched_root.mode,
                    active=active_action,
                    contextual=matched_root.mode == "contextual",
                ),
                policy_version=policy_version,
                epoch=epoch,
                ephemeral=matched_root.ephemeral,
                authorization_id=effective_authorization_id,
            )

        if ip_target is not None:
            excluded_reason = _ip_excluded_reason(ip_target)
            if excluded_reason:
                allowed_private = excluded_reason == "private" and matched_root.kind in (
                    "ip",
                    "cidr",
                )
                if not allowed_private:
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root.value,
                        mode=matched_root.mode,
                        reason_code="scope_excluded",
                        reason=(
                            f"address {ip_target.compressed} is excluded "
                            f"({excluded_reason})"
                        ),
                        excluded_reason=excluded_reason,
                        policy_version=policy_version,
                        epoch=epoch,
                        ephemeral=matched_root.ephemeral,
                    )
            pins = [ip_target.compressed]
            attestation_result, denial = self._tier3_attestation(
                canonical,
                mandate,
                now,
                matched_root,
                tier=effective_tier,
                policy_version=policy_version,
                epoch=epoch,
                attestation=attestation,
                evidence=attestation_evidence,
                ttl_seconds=ttl_seconds,
                authorization_id=effective_authorization_id,
                pinned_ips=pins,
                resolved=True,
            )
            if denial is not None:
                return denial
            attestation_payload = (
                attestation_result.to_dict()
                if attestation_result is not None
                else None
            )
            labels = (
                [attestation_result.label]
                if attestation_result is not None and attestation_result.label
                else []
            )
            decision = ScopeDecision(
                allowed=True,
                mode=matched_root.mode,
                matched_root=matched_root.value,
                canonical_host=canonical,
                pinned_ips=pins,
                reason_code="scope_allowed",
                reason=f"target matched {matched_root.value}",
                policy_version=policy_version,
                epoch=epoch,
                ephemeral=matched_root.ephemeral,
                attestation=attestation_payload,
                labels=labels,
                authorization_id=effective_authorization_id,
            )
            self.last_decision = decision
            self.matched_root = matched_root.value
            self.pinned_ips = pins
            self.resolved = True
            self.resolution_error = ""
            return decision

        allowed_roots = [
            root
            for root in roots
            if self._mode_allows(
                root.mode,
                active=active_action,
                authorized=effective_authorized,
            )
        ]
        selected_resolver = resolver if resolver is not None else self.resolver
        existing_raw_pins = list(self._pins.get(canonical, []))
        used_pending_pins = False
        if not existing_raw_pins and self._pending_pins and not self._pins:
            existing_raw_pins = list(self._pending_pins)
            used_pending_pins = True
        existing_aliases = list(self._cnames.get(canonical, []))
        if not existing_aliases and self._pending_cnames and not self._cnames:
            existing_aliases = [
                canonical_host(item)
                for item in self._pending_cnames
                if canonical_host(item)
            ]

        aliases = list(existing_aliases)
        if selected_resolver is not None:
            try:
                raw_resolution = selected_resolver(canonical)
            except Exception as exc:
                self.resolution_error = f"resolver error: {type(exc).__name__}"
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="scope_unresolved",
                    reason=f"resolution failed for {canonical}",
                    cname_chain=aliases,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=matched_root.ephemeral,
                    authorization_id=effective_authorization_id,
                )
            aliases, addresses = _coerce_resolution(raw_resolution)
            if not addresses:
                self.resolution_error = "no addresses returned"
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="scope_unresolved",
                    reason=f"hostname {canonical} did not resolve to an address",
                    cname_chain=aliases,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=matched_root.ephemeral,
                    authorization_id=effective_authorization_id,
                )
        else:
            addresses = list(existing_raw_pins)
            if not addresses:
                if self.allow_unresolved:
                    attestation_result, denial = self._tier3_attestation(
                        canonical,
                        mandate,
                        now,
                        matched_root,
                        tier=effective_tier,
                        policy_version=policy_version,
                        epoch=epoch,
                        attestation=attestation,
                        evidence=attestation_evidence,
                        ttl_seconds=ttl_seconds,
                        authorization_id=effective_authorization_id,
                        cname_chain=aliases,
                        resolved=False,
                    )
                    if denial is not None:
                        return denial
                    attestation_payload = (
                        attestation_result.to_dict()
                        if attestation_result is not None
                        else None
                    )
                    labels = (
                        [attestation_result.label]
                        if attestation_result is not None
                        and attestation_result.label
                        else []
                    )
                    self._pins.setdefault(canonical, [])
                    self._cnames[canonical] = aliases
                    decision = ScopeDecision(
                        allowed=True,
                        mode=matched_root.mode,
                        matched_root=matched_root.value,
                        canonical_host=canonical,
                        pinned_ips=[],
                        reason_code="scope_allowed",
                        reason=f"target matched {matched_root.value}",
                        policy_version=policy_version,
                        epoch=epoch,
                        cname_chain=aliases,
                        resolved=False,
                        ephemeral=matched_root.ephemeral,
                        attestation=attestation_payload,
                        labels=labels,
                        authorization_id=effective_authorization_id,
                    )
                    self.last_decision = decision
                    self.matched_root = matched_root.value
                    self.cname_chain = aliases
                    self.resolution_error = ""
                    return decision
                self.resolution_error = "no pinned addresses"
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="scope_unresolved",
                    reason=f"hostname {canonical} has no pinned address",
                    cname_chain=aliases,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=matched_root.ephemeral,
                    authorization_id=effective_authorization_id,
                )

        previous_pins: List[str] = []
        if existing_raw_pins:
            for raw_pin in existing_raw_pins:
                parsed_pin = _parse_ip(raw_pin)
                if parsed_pin is None:
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root.value,
                        mode=matched_root.mode,
                        reason_code="scope_unresolved",
                        reason=f"pinned address {raw_pin!r} is invalid",
                        cname_chain=aliases,
                        resolved=True,
                        policy_version=policy_version,
                        epoch=epoch,
                        ephemeral=matched_root.ephemeral,
                        authorization_id=effective_authorization_id,
                    )
                previous_pins.append(parsed_pin.compressed)
            previous_pins = sorted(dict.fromkeys(previous_pins))

        parsed_addresses: List[IPAddress] = []
        for address in addresses:
            parsed = _parse_ip(address)
            if parsed is None:
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="scope_unresolved",
                    reason=f"resolved address {address!r} is invalid",
                    cname_chain=aliases,
                    resolved=True,
                    pinned_ips=addresses,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=matched_root.ephemeral,
                    authorization_id=effective_authorization_id,
                )
            parsed_addresses.append(parsed)
        new_pinned = sorted({item.compressed for item in parsed_addresses})

        for alias in aliases:
            alias_ip = _parse_ip(alias)
            for excluded_root in excluded_roots:
                if _root_matches(alias, alias_ip, excluded_root.value):
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root.value,
                        mode=matched_root.mode,
                        reason_code="scope_excluded",
                        reason=(
                            f"CNAME target {alias} matches excluded root "
                            f"{excluded_root.value}"
                        ),
                        excluded_reason="excluded_root",
                        cname_chain=aliases,
                        resolved=bool(addresses),
                        pinned_ips=new_pinned,
                        policy_version=policy_version,
                        epoch=epoch,
                        ephemeral=matched_root.ephemeral,
                        authorization_id=effective_authorization_id,
                    )
            if not any(
                _root_matches(alias, alias_ip, root.value)
                for root in allowed_roots
            ):
                if not _is_explicit_host_root(canonical, allowed_roots):
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root.value,
                        mode=matched_root.mode,
                        reason_code="scope_denied",
                        reason=f"CNAME target {alias} is outside the active scope",
                        cname_chain=aliases,
                        resolved=bool(addresses),
                        pinned_ips=new_pinned,
                        policy_version=policy_version,
                        epoch=epoch,
                        ephemeral=matched_root.ephemeral,
                        authorization_id=effective_authorization_id,
                    )

        explicit_host = _is_explicit_host_root(canonical, allowed_roots)
        for parsed in parsed_addresses:
            for excluded_root in excluded_roots:
                if _root_matches(parsed.compressed, parsed, excluded_root.value):
                    return self._deny(
                        canonical=canonical,
                        matched_root=matched_root.value,
                        mode=matched_root.mode,
                        reason_code="scope_excluded",
                        reason=(
                            f"resolved address {parsed.compressed} matches excluded "
                            f"root {excluded_root.value}"
                        ),
                        excluded_reason="excluded_root",
                        cname_chain=aliases,
                        resolved=True,
                        pinned_ips=new_pinned,
                        policy_version=policy_version,
                        epoch=epoch,
                        ephemeral=matched_root.ephemeral,
                        authorization_id=effective_authorization_id,
                    )
            excluded_reason = _ip_excluded_reason(parsed)
            if excluded_reason:
                if excluded_reason == "private":
                    explicit_network = any(
                        root.kind in ("ip", "cidr")
                        and _root_matches(parsed.compressed, parsed, root.value)
                        for root in allowed_roots
                    )
                    if explicit_host and explicit_network:
                        continue
                return self._deny(
                    canonical=canonical,
                    matched_root=matched_root.value,
                    mode=matched_root.mode,
                    reason_code="scope_excluded",
                    reason=(
                        f"resolved address {parsed.compressed} is excluded "
                        f"({excluded_reason})"
                    ),
                    excluded_reason=excluded_reason,
                    cname_chain=aliases,
                    resolved=True,
                    pinned_ips=new_pinned,
                    policy_version=policy_version,
                    epoch=epoch,
                    ephemeral=matched_root.ephemeral,
                    authorization_id=effective_authorization_id,
                )

        if previous_pins and previous_pins != new_pinned:
            return self._deny(
                canonical=canonical,
                matched_root=matched_root.value,
                mode=matched_root.mode,
                reason_code="scope_changed",
                reason=f"pinned addresses changed from {previous_pins} to {new_pinned}",
                cname_chain=aliases,
                resolved=True,
                pinned_ips=previous_pins,
                policy_version=policy_version,
                epoch=epoch,
                ephemeral=matched_root.ephemeral,
                authorization_id=effective_authorization_id,
            )

        if selected_resolver is not None or new_pinned or used_pending_pins:
            self._pins[canonical] = list(new_pinned)
            if selected_resolver is not None:
                self._pending_pins = []
                self._pins[canonical] = list(new_pinned)
        self._cnames[canonical] = list(aliases)
        if selected_resolver is not None:
            self._pending_cnames = []
        res = bool(new_pinned) or self.resolved
        attestation_result, denial = self._tier3_attestation(
            canonical,
            mandate,
            now,
            matched_root,
            tier=effective_tier,
            policy_version=policy_version,
            epoch=epoch,
            attestation=attestation,
            evidence=attestation_evidence,
            ttl_seconds=ttl_seconds,
            authorization_id=effective_authorization_id,
            cname_chain=aliases,
            pinned_ips=new_pinned,
            resolved=res,
        )
        if denial is not None:
            return denial
        attestation_payload = (
            attestation_result.to_dict()
            if attestation_result is not None
            else None
        )
        labels = (
            [attestation_result.label]
            if attestation_result is not None and attestation_result.label
            else []
        )
        decision = ScopeDecision(
            allowed=True,
            mode=matched_root.mode,
            matched_root=matched_root.value,
            canonical_host=canonical,
            pinned_ips=new_pinned,
            reason_code="scope_allowed",
            reason=f"target matched {matched_root.value}",
            policy_version=policy_version,
            epoch=epoch,
            cname_chain=aliases,
            resolved=res,
            ephemeral=matched_root.ephemeral,
            attestation=attestation_payload,
            labels=labels,
            authorization_id=effective_authorization_id,
        )
        self.last_decision = decision
        self.matched_root = matched_root.value
        self.pinned_ips = list(new_pinned)
        self.cname_chain = list(aliases)
        self.resolved = res
        self.resolution_error = ""
        return decision

    def evaluate(
        self,
        target: Any = None,
        mandate: Any = None,
        policy: Any = None,
        now: Any = None,
        **kwargs: Any,
    ) -> ScopeDecision:
        return self.resolve(target, mandate, policy, now, **kwargs)

    check = evaluate

    def allows(
        self,
        target: Any = None,
        mandate: Any = None,
        policy: Any = None,
        now: Any = None,
        **kwargs: Any,
    ) -> bool:
        try:
            return bool(
                self.resolve(target, mandate, policy, now, **kwargs).allowed
            )
        except Exception:
            return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "roots": [root.to_dict() for root in self.roots],
            "excluded": [root.value for root in self.excluded_roots],
            "policy_version": self.policy_version,
            "epoch": int(self.epoch),
            "target": self.target,
            "pinned_ips": list(self.pinned_ips),
            "cname_chain": list(self.cname_chain),
            "resolved": bool(self.resolved),
            "matched_root": self.matched_root,
            "resolution_error": self.resolution_error,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ScopeResolver":
        return cls(
            roots=list(raw.get("roots", []) or []),
            excluded=list(raw.get("excluded", []) or []),
            mode=str(raw.get("mode", DEFAULT_SCOPE_MODE) or DEFAULT_SCOPE_MODE),
            policy_version=str(
                raw.get("policy_version", SCOPE_POLICY_VERSION)
                or SCOPE_POLICY_VERSION
            ),
            epoch=int(raw.get("epoch", 0) or 0),
            target=raw.get("target"),
            pinned_ips=[str(item) for item in raw.get("pinned_ips", []) or []],
            cname_chain=[str(item) for item in raw.get("cname_chain", []) or []],
        )


def resolve(
    target: Any,
    mandate: Any = None,
    policy: Any = None,
    now: Any = None,
    *,
    roots: Optional[Sequence[RootSpec]] = None,
    excluded: Optional[Sequence[RootSpec]] = None,
    mode: str = DEFAULT_SCOPE_MODE,
    resolver: Optional[Callable[[str], Any]] = None,
    policy_version: str = SCOPE_POLICY_VERSION,
    epoch: int = 0,
    pinned_ips: Optional[Sequence[str]] = None,
    cname_chain: Optional[Sequence[str]] = None,
    allow_unresolved: bool = False,
    action: str = "",
    active: Optional[bool] = None,
    tier: Optional[int] = None,
    authorized: bool = False,
    context_authorized: Optional[bool] = None,
    authorization_id: str = "",
    attestation: Any = None,
    attestation_verifier: Optional[Any] = None,
    attestation_evidence: Optional[Mapping[str, Any]] = None,
    machine: Any = _NO_EVIDENCE,
    dns_txt: Any = _NO_EVIDENCE,
    http_header: Any = _NO_EVIDENCE,
    ttl_seconds: Optional[Any] = None,
    machine_reader: Optional[Callable[[str], Any]] = None,
    dns_txt_reader: Optional[Callable[[str], Any]] = None,
    http_header_reader: Optional[Callable[[str], Any]] = None,
    attestation_ttl_seconds: Optional[float] = None,
) -> ScopeDecision:
    """Resolve a single target against a mandate or explicit roots."""
    if mandate is not None:
        try:
            engine = ScopeResolver.from_mandate(
                mandate,
                policy=policy,
                resolver=resolver,
                excluded=excluded,
                target=target,
                pinned_ips=pinned_ips,
                cname_chain=cname_chain,
                allow_unresolved=allow_unresolved,
                mode=mode,
                attestation=attestation,
                attestation_verifier=attestation_verifier,
                machine_reader=machine_reader,
                dns_txt_reader=dns_txt_reader,
                http_header_reader=http_header_reader,
                attestation_ttl_seconds=attestation_ttl_seconds,
            )
        except ScopeResolutionError as exc:
            return ScopeDecision(
                allowed=False,
                mode=mode,
                matched_root="",
                canonical_host=canonical_host(target),
                reason_code=exc.code or "scope_invalid",
                reason=str(exc),
                policy_version=str(
                    _policy_value(policy, "policy_version")
                    or _mandate_value(mandate, "policy_version")
                    or SCOPE_POLICY_VERSION
                ),
                epoch=int(_policy_value(policy, "epoch", 0) or 0),
            )
        return engine.resolve(
            target,
            policy=policy,
            now=now,
            action=action,
            active=active,
            tier=tier,
            authorized=authorized,
            context_authorized=context_authorized,
            authorization_id=authorization_id,
            attestation=attestation,
            attestation_evidence=attestation_evidence,
            machine=machine,
            dns_txt=dns_txt,
            http_header=http_header,
            ttl_seconds=ttl_seconds,
        )
    engine = ScopeResolver(
        roots=roots,
        excluded=excluded,
        mode=mode,
        resolver=resolver,
        policy_version=policy_version,
        epoch=epoch,
        target=target,
        pinned_ips=pinned_ips,
        cname_chain=cname_chain,
        allow_unresolved=allow_unresolved,
        mandate=mandate,
        attestation=attestation,
        attestation_verifier=attestation_verifier,
        machine_reader=machine_reader,
        dns_txt_reader=dns_txt_reader,
        http_header_reader=http_header_reader,
        attestation_ttl_seconds=attestation_ttl_seconds,
    )
    return engine.resolve(
        target,
        policy=policy,
        now=now,
        action=action,
        active=active,
        tier=tier,
        authorized=authorized,
        context_authorized=context_authorized,
        authorization_id=authorization_id,
        attestation=attestation,
        attestation_evidence=attestation_evidence,
        machine=machine,
        dns_txt=dns_txt,
        http_header=http_header,
        ttl_seconds=ttl_seconds,
    )
