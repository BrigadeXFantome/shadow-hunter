#!/usr/bin/env python3
"""RunContext — shared authorization envelope for pentx phases."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple
from urllib.parse import urlparse

from findings_schema import normalize_engagement_mode
from scope_context import ScopeContext
from scope_resolver import (
    ScopeResolver,
    canonical_root,
    host_in_scope,
)

SAFE_PHASE_ACTIONS = frozenset({"PASSIVE", "SCAN"})


@dataclass
class PhaseAuthorization:
    allowed: bool
    skipped: bool = False
    decision: Any = None
    reason: str = ""

    @property
    def halted(self) -> bool:
        return not self.allowed and not self.skipped

    @property
    def profile(self) -> Any:
        return getattr(self.decision, "profile", None)

    @property
    def directive(self) -> Any:
        return getattr(self.decision, "directive", None)

    @property
    def mode(self) -> str:
        mode = getattr(self.decision, "mode", None)
        return getattr(mode, "value", str(mode or ""))


def _default_base_url(target: Any) -> str:
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"http://{text}"
    parsed = urlparse(text)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or text
    port = parsed.port
    if port and port not in (80, 443):
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def _normalize_host(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"//{text}"
    parsed = urlparse(text)
    return (parsed.hostname or "").strip(".").lower()


def _host_matches(host: str, allowed: Iterable[str]) -> bool:
    normalized = _normalize_host(host)
    if not normalized:
        return False
    for item in allowed:
        candidate = _normalize_host(item)
        if candidate and (normalized == candidate or normalized.endswith(f".{candidate}")):
            return True
    return False


def _scope_item(value: Any) -> Any:
    if isinstance(value, dict):
        copied = dict(value)
        if "value" in copied:
            copied["value"] = canonical_root(copied.get("value")) or str(
                copied.get("value") or ""
            )
        return copied
    text = str(value or "").strip()
    if not text:
        return ""
    return value


def _scope_items(values: Optional[Iterable[Any]]) -> list:
    items = []
    for item in values or []:
        normalized = _scope_item(item)
        if normalized:
            items.append(normalized)
    return items


def _findings_payload(store: Any = None, findings: Any = None) -> Any:
    if findings is not None:
        return findings
    if store is not None and hasattr(store, "get_all"):
        return store.get_all()
    return None


class RunContext:
    """Immutable target/goal envelope plus one authorization cache per run."""

    def __init__(
        self,
        target: Any,
        out_dir: Any = "output",
        base_url: Optional[str] = None,
        *,
        goal: str = "RECON",
        gate: Any = None,
        safe_mode: bool = False,
        phase: Optional[int] = None,
        scope: Optional[Iterable[Any]] = None,
        excluded: Optional[Iterable[Any]] = None,
        scope_context: Optional[Any] = None,
        scope_resolver: Optional[Any] = None,
        scope_version_store: Optional[Any] = None,
        scope_policy: Optional[Any] = None,
    ):
        self.target = str(target)
        self.out_dir = Path(out_dir)
        self.base_url = str(base_url or _default_base_url(target))
        self.goal = str(goal or "RECON")
        self.gate = gate
        self.safe_mode = bool(safe_mode)
        self.phase = int(phase) if phase is not None else None
        self.scope = _scope_items(scope)
        self.excluded = _scope_items(excluded)
        self.scope_context = scope_context
        self.scope_resolver = scope_resolver
        self.scope_version_store = scope_version_store
        self.scope_policy = scope_policy
        self._phase_cache: Dict[Tuple[int, str, str], PhaseAuthorization] = {}
        self._action_cache: Dict[str, Any] = {}
        self._runtime: Dict[str, Any] = {}
        self._scope_cache_marker: list = [None]
        self._traffic_proxy: Optional[Any] = None

    @classmethod
    def create(
        cls,
        target: Any,
        out_dir: Any = "output",
        base_url: Optional[str] = None,
        *,
        goal: str = "RECON",
        gate: Any = None,
        safe_mode: bool = False,
        phase: Optional[int] = None,
        scope: Optional[Iterable[Any]] = None,
        excluded: Optional[Iterable[Any]] = None,
        scope_context: Optional[Any] = None,
        scope_resolver: Optional[Any] = None,
        scope_version_store: Optional[Any] = None,
        scope_policy: Optional[Any] = None,
    ) -> "RunContext":
        return cls(
            target,
            out_dir,
            base_url,
            goal=goal,
            gate=gate,
            safe_mode=safe_mode,
            phase=phase,
            scope=scope,
            excluded=excluded,
            scope_context=scope_context,
            scope_resolver=scope_resolver,
            scope_version_store=scope_version_store,
            scope_policy=scope_policy,
        )

    def for_phase(
        self,
        phase: int,
        *,
        base_url: Optional[str] = None,
        out_dir: Any = None,
    ) -> "RunContext":
        child = RunContext(
            self.target,
            out_dir if out_dir is not None else self.out_dir,
            base_url or self.base_url,
            goal=self.goal,
            gate=self.gate,
            safe_mode=self.safe_mode,
            phase=phase,
            scope=self.scope,
            excluded=self.excluded,
            scope_context=self.scope_context,
            scope_resolver=self.scope_resolver,
            scope_version_store=self.scope_version_store,
            scope_policy=self.scope_policy,
        )
        child._phase_cache = self._phase_cache
        child._action_cache = self._action_cache
        child._runtime = self._runtime
        child._scope_cache_marker = self._scope_cache_marker
        child._traffic_proxy = self._traffic_proxy
        return child

    def set_directive(self, directive: Any) -> None:
        self._runtime["directive"] = directive

    def set_traffic_proxy(self, proxy: Optional[Any]) -> None:
        self._traffic_proxy = proxy

    def traffic_proxy(self) -> Optional[Any]:
        if self._traffic_proxy is not None:
            return self._traffic_proxy
        return self._runtime.get("traffic_proxy")

    def set_execution_metadata(
        self,
        *,
        mission_id: Optional[str] = None,
        action_id: Optional[str] = None,
        request_id: Optional[str] = None,
        engagement_mode: Optional[str] = None,
        target: Optional[str] = None,
        scope: Optional[Iterable[Any]] = None,
        scope_version: Optional[int] = None,
        scope_version_hash: Optional[str] = None,
        execution_profile: Optional[str] = None,
        execution_backend: Optional[str] = None,
        execution_assurance: Optional[str] = None,
        execution_reason: Optional[str] = None,
        execution_sandboxed: Optional[bool] = None,
    ) -> None:
        normalized_mode: Optional[str] = None
        if engagement_mode is not None:
            normalized_mode = normalize_engagement_mode(engagement_mode)
        metadata = self._runtime.setdefault("execution_metadata", {})
        for key, value in (
            ("mission_id", mission_id),
            ("action_id", action_id),
            ("request_id", request_id),
            ("target", target),
            ("execution_profile", execution_profile),
            ("execution_backend", execution_backend),
            ("execution_assurance", execution_assurance),
            ("execution_reason", execution_reason),
        ):
            if value is not None:
                metadata[key] = str(value or "")
        if execution_sandboxed is not None:
            metadata["execution_sandboxed"] = bool(execution_sandboxed)
        if engagement_mode is not None:
            metadata["engagement_mode"] = normalized_mode or ""
        if scope is not None:
            metadata["scope"] = _scope_items(scope)
        if scope_version is not None:
            metadata["scope_version"] = int(scope_version)
        if scope_version_hash is not None:
            metadata["scope_version_hash"] = str(scope_version_hash)
        if scope_version is None and scope_version_hash is None:
            version, version_hash = self.active_scope_version_info()
            if version or version_hash:
                metadata["scope_version"] = version
                metadata["scope_version_hash"] = version_hash

    def execution_metadata(self) -> Dict[str, Any]:
        metadata = self._runtime.get("execution_metadata", {})
        result = dict(metadata) if isinstance(metadata, dict) else {}
        if "scope_version" not in result and "scope_version_hash" not in result:
            version, version_hash = self.active_scope_version_info()
            if version or version_hash:
                result["scope_version"] = version
                result["scope_version_hash"] = version_hash
        return result

    def grant_intrusive_authorization(
        self,
        *,
        action_id: str = "",
        mode: str = "",
        engagement_mode: str = "",
        plan_hash: str = "",
        mission_id: str = "",
        target: str = "",
        scope: Optional[Iterable[Any]] = None,
    ) -> None:
        metadata = self.execution_metadata()
        self._runtime["intrusive_authorization"] = {
            "granted": True,
            "action_id": str(action_id or ""),
            "mode": str(mode or ""),
            "engagement_mode": str(engagement_mode or ""),
            "plan_hash": str(plan_hash or ""),
            "mission_id": str(mission_id or metadata.get("mission_id", "")),
            "target": str(target or metadata.get("target", self.base_url)),
            "scope": _scope_items(scope if scope is not None else self.scope),
        }

    def clear_intrusive_authorization(self) -> None:
        self._runtime.pop("intrusive_authorization", None)

    def intrusive_authorization(self) -> Optional[Dict[str, Any]]:
        grant = self._runtime.get("intrusive_authorization")
        if isinstance(grant, dict) and grant.get("granted") is True:
            return dict(grant)
        return None

    def runtime_directive(self) -> Any:
        return self._runtime.get("directive")

    def runtime_profile(self) -> Any:
        directive = self.runtime_directive()
        if directive is None:
            return None
        constraints = getattr(directive, "constraints", {}) or {}
        if constraints.get("apply_profile"):
            return getattr(directive, "profile", None)
        return None

    def clear_authorization_cache(self) -> None:
        self._phase_cache.clear()
        self._action_cache.clear()
        self._scope_cache_marker[0] = None

    def _scope_version_store(self) -> Any:
        if self.scope_version_store is not None:
            return self.scope_version_store
        for attr in ("scope_version_store", "scope_store"):
            store = getattr(self.gate, attr, None)
            if store is not None and hasattr(store, "current_version"):
                return store
        return None

    def active_scope_version_info(self) -> Tuple[int, str]:
        store = self._scope_version_store()
        if store is None:
            return (0, "")
        try:
            if not bool(store.initialized):
                return (0, "")
            version = store.current_version()
            return (int(version.version), str(version.content_hash))
        except Exception:
            return (0, "")

    def _refresh_scope_authorization_cache(self) -> None:
        version, version_hash = self.active_scope_version_info()
        marker = (
            version,
            version_hash,
            str(getattr(self.gate, "policy_version", "") or ""),
            str(getattr(getattr(self.gate, "mandate", None), "mandate_id", "") or ""),
            str(getattr(getattr(self.gate, "mandate", None), "nonce", "") or ""),
            int(getattr(self.gate, "epoch", 0) or 0),
            str(self.scope_policy or ""),
        )
        if marker != self._scope_cache_marker[0]:
            self._phase_cache.clear()
            self._action_cache.clear()
            self._scope_cache_marker[0] = marker

    def _version_scope_allows(self, target: Any, action: str) -> Optional[bool]:
        store = self._scope_version_store()
        if store is None:
            return None
        try:
            if not bool(store.initialized):
                return False
            effective = getattr(self.gate, "_effective_store_scope", None)
            if callable(effective):
                _version, effective_mandate, resolver = effective()
                clock = getattr(self.gate, "clock", None)
                now = clock() if callable(clock) else None
                decision = resolver.resolve(
                    str(target or self.target),
                    mandate=effective_mandate,
                    action=str(action or ""),
                    now=now,
                )
                if decision.allowed:
                    grant_scope = getattr(
                        getattr(self.gate, "grant", None), "scope", None
                    )
                    if grant_scope and not host_in_scope(
                        str(target or self.target), grant_scope
                    ):
                        return False
                return bool(decision.allowed)
            version = store.current_version()
            baseline = store.initial_mandate
            excluded = list(version.excluded or ())
            if baseline is not None:
                excluded.extend(baseline.scope_exclusions or ())
            try:
                policy = store.policy or {}
                excluded.extend(policy.get("excluded", []) or [])
            except Exception:
                pass
            excluded.extend(self.excluded)
            canonical_excluded = []
            seen = set()
            for item in excluded:
                raw = item.get("value") if isinstance(item, dict) else item
                text = str(raw or "")
                if not text or text.startswith("special:"):
                    continue
                canonical = canonical_root(text)
                if canonical and canonical not in seen:
                    seen.add(canonical)
                    canonical_excluded.append(canonical)
            mandate = {
                "mandate_id": str(version.mandate_id),
                "mission_id": str(version.mission_id),
                "scope_roots": [dict(item) for item in version.scope_roots],
                "scope_exclusions": sorted(canonical_excluded),
                "policy_version": str(version.policy_version),
                "policy_hash": str(version.policy_hash),
            }
            resolver = ScopeResolver.from_mandate(
                mandate,
                resolver=self.scope_resolver
                or getattr(self.gate, "scope_resolver", None),
                allow_unresolved=True,
            )
            clock = getattr(self.gate, "clock", None)
            now = clock() if callable(clock) else None
            decision = resolver.resolve(
                str(target or self.target),
                mandate=mandate,
                action=str(action or ""),
                now=now,
            )
            return bool(decision.allowed)
        except Exception:
            return False

    def _scope_context(self) -> Any:
        if isinstance(self.scope_context, ScopeResolver):
            return self.scope_context
        if isinstance(self.scope_context, ScopeContext):
            return self.scope_context
        if isinstance(self.scope_context, dict):
            return ScopeContext.from_dict(self.scope_context)
        gate_scope = getattr(self.gate, "scope_context", None)
        if isinstance(gate_scope, (ScopeContext, ScopeResolver)):
            return gate_scope
        if isinstance(gate_scope, dict):
            return ScopeContext.from_dict(gate_scope)
        resolver = self.scope_resolver or getattr(
            self.gate, "scope_resolver", None
        )
        if isinstance(resolver, ScopeResolver) and not self.scope:
            return resolver
        return ScopeContext.build(
            self.target,
            scope=self.scope or None,
            excluded=self.excluded or None,
            resolver=resolver,
        )

    def allows_host(self, target: Any = None, *, action: str = "") -> bool:
        try:
            version_decision = self._version_scope_allows(target, action)
            if version_decision is not None:
                return version_decision
            return self._scope_context().allows(
                target or self.target,
                action=action,
            )
        except Exception:
            return False

    def authorize_phase(
        self,
        action: str,
        label: Optional[str] = None,
        *,
        phase: Optional[int] = None,
        store: Any = None,
        target: Any = None,
        findings: Any = None,
    ) -> PhaseAuthorization:
        action_name = str(action).strip().upper()
        self._refresh_scope_authorization_cache()
        phase_no = int(phase) if phase is not None else (self.phase or 0)
        label = label or f"Phase {phase_no or '?'}"
        phase_target = target or self.base_url
        key = (phase_no, action_name, str(phase_target or ""))
        cached = self._phase_cache.get(key)
        if cached is not None:
            return cached

        if not self.allows_host(phase_target, action=action_name):
            auth = PhaseAuthorization(False, reason="scope_denied")
            self._phase_cache[key] = auth
            return auth
        if self.gate is None:
            if self.safe_mode and action_name not in SAFE_PHASE_ACTIONS:
                auth = PhaseAuthorization(False, skipped=True, reason="safe mode")
                print(f"  [CONTEXT] {label} skipped by safe mode")
            else:
                auth = PhaseAuthorization(True)
            self._phase_cache[key] = auth
            return auth

        decision = self.gate.evaluate(
            action_name,
            self.goal,
            _findings_payload(store, findings),
            target=phase_target,
            phase=phase_no or None,
        )
        print(
            f"  [CONTEXT] {label}: {decision.status.value} "
            f"(canonical={decision.canonical_tier}, L={decision.level:.2f}, "
            f"mode={getattr(getattr(decision, 'mode', None), 'value', getattr(decision, 'mode', ''))}, "
            f"source={decision.authorization_source})"
        )
        if decision.allowed:
            auth = PhaseAuthorization(True, decision=decision)
        elif decision.status.value == "safe_blocked":
            auth = PhaseAuthorization(
                False, skipped=True, decision=decision, reason="safe mode"
            )
        else:
            auth = PhaseAuthorization(
                False, decision=decision, reason=decision.status.value
            )
        self._phase_cache[key] = auth
        return auth

    def require_action(
        self,
        action: str,
        *,
        store: Any = None,
        target: Any = None,
        findings: Any = None,
    ) -> Any:
        if self.gate is None:
            return None
        action_name = str(action).strip().upper()
        self._refresh_scope_authorization_cache()
        if action_name in self._action_cache:
            return self._action_cache[action_name]
        decision = self.gate.require(
            action_name,
            self.goal,
            _findings_payload(store, findings),
            target=target or self.base_url,
            phase=self.phase,
        )
        self._action_cache[action_name] = decision
        return decision

    def to_dict(self) -> Dict[str, Any]:
        scope_context = self.scope_context
        to_dict = getattr(scope_context, "to_dict", None)
        if callable(to_dict):
            scope_context = to_dict()
        return {
            "target": self.target,
            "out_dir": str(self.out_dir),
            "base_url": self.base_url,
            "goal": self.goal,
            "phase": self.phase,
            "safe_mode": self.safe_mode,
            "scope": list(self.scope),
            "excluded": list(self.excluded),
            "scope_context": scope_context,
            "gate": self.gate is not None,
        }


def ensure_context(
    context: Optional[RunContext] = None,
    *,
    target: Any = "",
    out_dir: Any = "output",
    base_url: Optional[str] = None,
    goal: str = "RECON",
    gate: Any = None,
    safe_mode: bool = False,
    phase: Optional[int] = None,
) -> RunContext:
    if context is not None:
        return context
    print("  [CONTEXT] standalone phase run: no RunContext supplied; gate not enforced")
    return RunContext.create(
        target,
        out_dir,
        base_url,
        goal=goal,
        gate=gate,
        safe_mode=safe_mode,
        phase=phase,
    )
