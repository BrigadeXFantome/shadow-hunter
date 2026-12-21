#!/usr/bin/env python3
"""Compatibility facade for the ADR-0002 scope resolver.

The stateful rules now live in :mod:`scope_resolver`; this module keeps the
S0 ``ScopeContext`` API and helpers stable for callers and mission state.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from scope_resolver import (
    DEFAULT_PORTS,
    DEFAULT_SCOPE_MODE,
    MODE_RANK,
    SCOPE_MODES,
    SCOPE_POLICY_VERSION,
    ScopeDecision,
    ScopeResolutionError,
    ScopeResolver,
    ScopeRoot,
    _canonical_hostname,
    _coerce_resolution,
    _effective_ip,
    _ip_excluded_reason,
    _match_specificity,
    _parse_ip,
    _root_matches,
    _root_parts,
    _root_value,
    canonical_host,
    canonical_root,
    host,
    host_in_scope,
    infer_ports,
    infer_scope,
    is_ip,
    port,
    registrable_domain,
)


def _canonical_target(value: Any) -> str:
    text = "" if value is None else str(value).strip()
    if text and "://" not in text and "/" in text:
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    return canonical_host(value)


def _root_specs_from_items(
    items: Sequence[Any],
    *,
    default_mode: str,
    mode_for_strings: str,
) -> List[Dict[str, Any]]:
    specs: List[Dict[str, Any]] = []
    seen: set = set()
    for item in items:
        if isinstance(item, Mapping):
            value = item.get("value")
            root_mode = item.get("mode", mode_for_strings)
            ephemeral = item.get("ephemeral", False)
            notes = item.get("notes", "")
        elif isinstance(item, ScopeRoot):
            value = item.value
            root_mode = item.mode
            ephemeral = item.ephemeral
            notes = item.notes
        else:
            value = item
            root_mode = mode_for_strings
            ephemeral = False
            notes = ""
        raw_value = "" if value is None else str(value).strip()
        if not raw_value:
            continue
        root = canonical_root(raw_value)
        if not root:
            continue
        if not isinstance(root_mode, str):
            root_mode = default_mode
        key = (root, root_mode, bool(ephemeral), str(notes))
        if key in seen:
            continue
        seen.add(key)
        specs.append(
            {
                "value": root,
                "mode": root_mode,
                "ephemeral": bool(ephemeral),
                "notes": str(notes),
            }
        )
    return specs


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
    roots: List[Dict[str, Any]] = field(default_factory=list)
    _resolver: Any = field(default=None, repr=False, compare=False)
    _resolver_obj: Any = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.roots and self.scope:
            mode_for_strings = (
                self.mode if self.mode in SCOPE_MODES else DEFAULT_SCOPE_MODE
            )
            self.roots = _root_specs_from_items(
                self.scope,
                default_mode=DEFAULT_SCOPE_MODE,
                mode_for_strings=mode_for_strings,
            )

    @classmethod
    def build(
        cls,
        target: Any,
        *,
        scope: Optional[Sequence[Any]] = None,
        excluded: Optional[Sequence[Any]] = None,
        ports: Optional[Iterable[int]] = None,
        super_audit: bool = False,
        mode: str = DEFAULT_SCOPE_MODE,
        policy_version: str = SCOPE_POLICY_VERSION,
        epoch: int = 0,
        resolver: Any = None,
    ) -> "ScopeContext":
        raw_scope = list(scope or [])
        raw_excluded = list(excluded or [])
        resolver_obj = resolver if isinstance(resolver, ScopeResolver) else None
        resolver_callable = None if resolver_obj is not None else resolver
        if resolver_obj is not None and not raw_scope:
            raw_scope = [root.to_dict() for root in resolver_obj.roots]
            raw_excluded = raw_excluded or [
                root.value for root in resolver_obj.excluded_roots
            ]
            if mode == DEFAULT_SCOPE_MODE and resolver_obj.mode in SCOPE_MODES:
                mode = resolver_obj.mode
        inferred, inferred_excluded, quarantined = infer_scope(
            target,
            scope=raw_scope,
            excluded=raw_excluded,
        )
        context_mode = str(mode or DEFAULT_SCOPE_MODE)
        mode_for_strings = (
            context_mode if context_mode in SCOPE_MODES else DEFAULT_SCOPE_MODE
        )
        roots = _root_specs_from_items(
            raw_scope,
            default_mode=DEFAULT_SCOPE_MODE,
            mode_for_strings=mode_for_strings,
        )
        explicit_provided = any(
            str(_root_value(item) or "").strip()
            for item in raw_scope
        )
        if not roots and not explicit_provided and inferred:
            roots = [
                {
                    "value": root,
                    "mode": mode_for_strings,
                    "ephemeral": False,
                    "notes": "",
                }
                for root in inferred
            ]
        normalized_excluded = sorted(
            {
                root
                for root in (canonical_root(item) for item in raw_excluded)
                if root
            }
        )
        notes = []
        if super_audit and scope:
            notes.append("explicit operator scope is authoritative")
        if quarantined:
            notes.append("target is outside the active scope and quarantined")
        if policy_version != SCOPE_POLICY_VERSION:
            notes.append(f"scope policy version={policy_version}")
        return cls(
            target=_canonical_target(target),
            scope=inferred,
            excluded=normalized_excluded or inferred_excluded,
            quarantined=quarantined,
            ports=infer_ports(target, ports),
            source="explicit" if scope else "inferred",
            notes=notes,
            mode=context_mode,
            policy_version=str(policy_version or SCOPE_POLICY_VERSION),
            epoch=int(epoch),
            roots=roots,
            _resolver=resolver_callable,
            _resolver_obj=resolver_obj,
        )

    def _deny(
        self,
        *,
        canonical: str,
        matched_root: str,
        reason_code: str,
        reason: str,
        mode: Optional[str] = None,
        excluded_reason: str = "",
        cname_chain: Optional[Sequence[str]] = None,
        resolved: bool = False,
        pinned_ips: Optional[Sequence[str]] = None,
    ) -> ScopeDecision:
        return ScopeDecision(
            allowed=False,
            mode=self.mode if mode is None else mode,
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

    def _root_specs(self) -> List[Dict[str, Any]]:
        if self.roots:
            return [
                dict(spec) if isinstance(spec, Mapping) else spec
                for spec in self.roots
            ]
        mode_for_strings = (
            self.mode if self.mode in SCOPE_MODES else DEFAULT_SCOPE_MODE
        )
        return _root_specs_from_items(
            self.scope,
            default_mode=DEFAULT_SCOPE_MODE,
            mode_for_strings=mode_for_strings,
        )

    def _engine(self, resolver: Any = None) -> ScopeResolver:
        if isinstance(resolver, ScopeResolver):
            return resolver
        if isinstance(self._resolver, ScopeResolver) and resolver is None:
            return self._resolver
        selected = resolver if resolver is not None else self._resolver
        existing = self._resolver_obj
        if isinstance(existing, ScopeResolver):
            known = (
                None,
                self._resolver,
                existing,
                existing.resolver,
            )
            if any(selected is item for item in known):
                return existing
        engine = ScopeResolver(
            roots=self._root_specs(),
            excluded=self.excluded,
            mode=self.mode,
            resolver=selected,
            policy_version=self.policy_version,
            epoch=self.epoch,
            target=self.target,
            pinned_ips=self.pinned_ips or None,
            cname_chain=self.cname_chain or None,
            allow_unresolved=True,
        )
        self._resolver_obj = engine
        return engine

    def evaluate(
        self,
        target: Any = None,
        *,
        action: str = "",
        resolver: Any = None,
        active: Optional[bool] = None,
        authorized: bool = False,
        authorization_id: str = "",
        mandate: Any = None,
        policy: Any = None,
        now: Any = None,
        tier: Optional[int] = None,
        attestation: Any = None,
        attestation_evidence: Optional[Mapping[str, Any]] = None,
        machine: Any = None,
        dns_txt: Any = None,
        http_header: Any = None,
        ttl_seconds: Optional[Any] = None,
    ) -> ScopeDecision:
        raw_target = self.target if target is None else target
        canonical = _canonical_target(raw_target)
        if self.mode not in SCOPE_MODES:
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_invalid",
                reason=f"unsupported scope mode {self.mode!r}",
            )
        specs = self._root_specs()
        for spec in specs:
            spec_mode = spec.get("mode") if isinstance(spec, Mapping) else None
            if spec_mode not in SCOPE_MODES:
                return self._deny(
                    canonical=canonical,
                    matched_root=str(spec.get("value", "") if isinstance(spec, Mapping) else ""),
                    mode=spec_mode,
                    reason_code="scope_invalid",
                    reason=f"unsupported scope mode {spec_mode!r}",
                )
        try:
            engine = self._engine(resolver=resolver)
            decision = engine.resolve(
                raw_target,
                mandate=mandate,
                policy=policy,
                now=now,
                action=action,
                active=active,
                authorized=authorized,
                authorization_id=authorization_id,
                tier=tier,
                attestation=attestation,
                attestation_evidence=attestation_evidence,
                ttl_seconds=ttl_seconds,
                **{
                    key: value
                    for key, value in (
                        ("machine", machine),
                        ("dns_txt", dns_txt),
                        ("http_header", http_header),
                    )
                    if value is not None
                },
            )
        except ScopeResolutionError as exc:
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code=exc.code,
                reason=str(exc),
                resolved=False,
            )
        except Exception as exc:
            return self._deny(
                canonical=canonical,
                matched_root="",
                reason_code="scope_unresolved",
                reason=f"scope resolver error: {type(exc).__name__}",
                resolved=False,
            )
        if decision.allowed:
            self.matched_root = decision.matched_root
            self.pinned_ips = list(decision.pinned_ips)
            self.resolved = bool(decision.resolved)
            self.cname_chain = list(decision.cname_chain)
            self.resolution_error = ""
        elif decision.reason_code == "scope_unresolved":
            self.resolution_error = engine.resolution_error
        return decision

    def allows(
        self,
        target: Any = None,
        *,
        action: str = "",
        active: Optional[bool] = None,
        authorized: bool = False,
    ) -> bool:
        try:
            return self.evaluate(
                target,
                action=action,
                active=active,
                authorized=authorized,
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
            "roots": [
                dict(spec) if isinstance(spec, Mapping) else spec
                for spec in self._root_specs()
            ],
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ScopeContext":
        raw_roots = raw.get("roots")
        roots: List[Dict[str, Any]] = []
        if isinstance(raw_roots, list) and raw_roots:
            for item in raw_roots:
                if isinstance(item, Mapping):
                    roots.append(
                        {
                            "value": canonical_root(item.get("value")) or str(item.get("value")),
                            "mode": str(item.get("mode", DEFAULT_SCOPE_MODE) or DEFAULT_SCOPE_MODE),
                            "ephemeral": bool(item.get("ephemeral", False)),
                            "notes": str(item.get("notes", "")),
                        }
                    )
                else:
                    canonical = canonical_root(item)
                    if canonical:
                        roots.append(
                            {
                                "value": canonical,
                                "mode": str(
                                    raw.get("mode", DEFAULT_SCOPE_MODE)
                                    or DEFAULT_SCOPE_MODE
                                ),
                                "ephemeral": False,
                                "notes": "",
                            }
                        )
        context_mode = str(
            raw.get("mode", DEFAULT_SCOPE_MODE) or DEFAULT_SCOPE_MODE
        )
        return cls(
            target=str(raw.get("target", "")),
            scope=[str(item) for item in raw.get("scope", [])],
            excluded=[str(item) for item in raw.get("excluded", [])],
            quarantined=[str(item) for item in raw.get("quarantined", [])],
            ports=[
                int(item)
                for item in raw.get("ports", [])
                if str(item).isdigit()
            ],
            source=str(raw.get("source", "inferred")),
            notes=[str(item) for item in raw.get("notes", [])],
            mode=context_mode,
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
            roots=roots,
        )
