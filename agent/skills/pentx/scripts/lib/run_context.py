#!/usr/bin/env python3
"""RunContext — shared authorization envelope for pentx phases."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple
from urllib.parse import urlparse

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
        scope: Optional[Iterable[str]] = None,
        excluded: Optional[Iterable[str]] = None,
    ):
        self.target = str(target)
        self.out_dir = Path(out_dir)
        self.base_url = str(base_url or _default_base_url(target))
        self.goal = str(goal or "RECON")
        self.gate = gate
        self.safe_mode = bool(safe_mode)
        self.phase = int(phase) if phase is not None else None
        self.scope = [str(item) for item in (scope or []) if str(item).strip()]
        self.excluded = [str(item) for item in (excluded or []) if str(item).strip()]
        self._phase_cache: Dict[Tuple[int, str], PhaseAuthorization] = {}
        self._action_cache: Dict[str, Any] = {}
        self._runtime: Dict[str, Any] = {}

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
        scope: Optional[Iterable[str]] = None,
        excluded: Optional[Iterable[str]] = None,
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
        )
        child._phase_cache = self._phase_cache
        child._action_cache = self._action_cache
        child._runtime = self._runtime
        return child

    def set_directive(self, directive: Any) -> None:
        self._runtime["directive"] = directive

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

    def allows_host(self, target: Any = None) -> bool:
        """Compatibility helper. Scope is human context, never a veto."""
        del target
        return True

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
        phase_no = int(phase) if phase is not None else (self.phase or 0)
        key = (phase_no, action_name)
        cached = self._phase_cache.get(key)
        if cached is not None:
            return cached

        label = label or f"Phase {phase_no or '?'}"
        phase_target = target or self.base_url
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
        return {
            "target": self.target,
            "out_dir": str(self.out_dir),
            "base_url": self.base_url,
            "goal": self.goal,
            "phase": self.phase,
            "safe_mode": self.safe_mode,
            "scope": list(self.scope),
            "excluded": list(self.excluded),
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
