#!/usr/bin/env python3
"""Versioned, hash-chained human approval ledger for pentx.

The ledger coordinates the operator UI/API and the running mission. It is
authoritative for authorization: expiry, use limits, revocation, binding and
hash-chain integrity are checked before an approval can authorize anything.
Schema v2 stores canonical fields (``issued_at``, ``decision``, ``use_limit``,
``used_count``, ``revoked_at``) and ``hash``; legacy v1 ledgers are rejected on
normal reads and require explicit validated migration. Corruption or
incoherence fails closed with an explicit integrity error.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import stat
import tempfile
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse


DEFAULT_APPROVAL_TTL_SECONDS = 900
LEGACY_SCHEMA_VERSION = 1
SCHEMA_VERSION = 2
LEDGER_SCHEMA_VERSION = SCHEMA_VERSION
INTEGRITY_ERROR = "Integrity-Error"
REQUEST_FIELDS_V2 = frozenset(
    {
        "approval_id",
        "action",
        "target",
        "mission_id",
        "goal",
        "kind",
        "authorization_scope",
        "targets",
        "actions",
        "tier",
        "composite",
        "findings_hash",
        "mandate_id",
        "action_fingerprint",
        "requested_by",
        "issued_at",
        "expires_at",
        "status",
        "decision",
        "use_limit",
        "used_count",
        "last_used_at",
        "reason",
        "decision_id",
        "revoked_at",
        "metadata",
    }
)
LEGACY_REQUEST_FIELDS = frozenset({"requested_at", "max_uses", "use_count"})
DECISION_VALUES_V2 = frozenset({"", "approve", "deny", "revoke"})


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    REVOKED = "revoked"
    CONSUMED = "consumed"


class ApprovalError(PermissionError):
    pass


class ApprovalNotFound(ApprovalError):
    pass


class ApprovalExpired(ApprovalError):
    pass


class ApprovalConflict(ApprovalError):
    pass


class ApprovalBindingError(ApprovalError):
    pass


class ApprovalIntegrityError(ApprovalError):
    def __init__(self, message: Any):
        text = str(message)
        if not text.startswith(INTEGRITY_ERROR):
            text = f"{INTEGRITY_ERROR}: {text}"
        super().__init__(text)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_datetime(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_datetime(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def normalize_target(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"//{text}"
    parsed = urlparse(text)
    return (parsed.hostname or "").strip(".").lower()


def compute_action_fingerprint(
    action: Any,
    target: Any,
    *,
    mission_id: str = "",
    goal: str = "RECON",
    kind: str = "action",
) -> str:
    payload = {
        "action": str(action or "").strip().upper(),
        "target": normalize_target(target) or str(target or "").strip().lower(),
        "mission_id": str(mission_id or ""),
        "goal": str(goal or "RECON").strip().upper(),
        "kind": str(kind or "action").strip().lower(),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(init=False)
class ApprovalRequest:
    approval_id: str
    action: str
    target: str
    mission_id: str = ""
    goal: str = "RECON"
    kind: str = "action"
    authorization_scope: str = "action"
    targets: List[str] = field(default_factory=list)
    actions: List[str] = field(default_factory=list)
    tier: str = ""
    composite: float = 0.0
    findings_hash: str = ""
    mandate_id: str = ""
    action_fingerprint: str = ""
    requested_by: str = "pentx"
    requested_at: str = field(default_factory=lambda: format_datetime(utc_now()))
    expires_at: str = ""
    status: str = ApprovalStatus.PENDING.value
    max_uses: int = 1
    use_count: int = 0
    last_used_at: str = ""
    reason: str = ""
    decision_id: str = ""
    revoked_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    decision: str = ""

    def __init__(
        self,
        approval_id: str,
        action: str,
        target: str,
        mission_id: str = "",
        goal: str = "RECON",
        kind: str = "action",
        authorization_scope: str = "action",
        targets: Optional[List[str]] = None,
        actions: Optional[List[str]] = None,
        tier: str = "",
        composite: float = 0.0,
        findings_hash: str = "",
        mandate_id: str = "",
        action_fingerprint: str = "",
        requested_by: str = "pentx",
        requested_at: Optional[str] = None,
        expires_at: str = "",
        status: str = ApprovalStatus.PENDING.value,
        max_uses: Optional[int] = None,
        use_count: Optional[int] = None,
        last_used_at: str = "",
        reason: str = "",
        decision_id: str = "",
        revoked_at: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        decision: str = "",
        *,
        issued_at: Optional[str] = None,
        use_limit: Optional[int] = None,
        used_count: Optional[int] = None,
    ) -> None:
        if issued_at is not None:
            if requested_at not in (None, "", issued_at):
                raise ValueError("conflicting issued_at and requested_at")
            requested_at = issued_at
        if requested_at is None:
            requested_at = format_datetime(utc_now())
        if use_limit is not None:
            if max_uses is not None and int(max_uses) != int(use_limit):
                raise ValueError("conflicting use_limit and max_uses")
            max_uses = use_limit
        if max_uses is None:
            max_uses = 1
        if used_count is not None:
            if use_count is not None and int(use_count) != int(used_count):
                raise ValueError("conflicting used_count and use_count")
            use_count = used_count
        if use_count is None:
            use_count = 0
        self.approval_id = approval_id
        self.action = action
        self.target = target
        self.mission_id = mission_id
        self.goal = goal
        self.kind = kind
        self.authorization_scope = authorization_scope
        self.targets = list(targets or [])
        self.actions = list(actions or [])
        self.tier = tier
        self.composite = float(composite or 0.0)
        self.findings_hash = findings_hash
        self.mandate_id = mandate_id
        self.action_fingerprint = action_fingerprint
        self.requested_by = requested_by
        self.requested_at = str(requested_at)
        self.expires_at = str(expires_at or "")
        self.status = str(status or ApprovalStatus.PENDING.value)
        self.max_uses = int(max_uses)
        self.use_count = int(use_count)
        self.last_used_at = str(last_used_at or "")
        self.reason = str(reason or "")
        self.decision_id = str(decision_id or "")
        self.revoked_at = str(revoked_at or "")
        self.metadata = dict(metadata or {})
        self.decision = str(decision or "").strip().lower()

    @property
    def issued_at(self) -> str:
        return self.requested_at

    @issued_at.setter
    def issued_at(self, value: str) -> None:
        self.requested_at = str(value)

    @property
    def use_limit(self) -> int:
        return self.max_uses

    @use_limit.setter
    def use_limit(self, value: int) -> None:
        self.max_uses = int(value)

    @property
    def used_count(self) -> int:
        return self.use_count

    @used_count.setter
    def used_count(self, value: int) -> None:
        self.use_count = int(value)

    @classmethod
    def create(
        cls,
        action: Any,
        target: Any,
        *,
        mission_id: str = "",
        goal: str = "RECON",
        kind: str = "action",
        authorization_scope: str = "action",
        targets: Optional[Iterable[str]] = None,
        actions: Optional[Iterable[str]] = None,
        tier: str = "",
        composite: float = 0.0,
        findings_hash: str = "",
        mandate_id: str = "",
        action_fingerprint: str = "",
        requested_by: str = "pentx",
        ttl_seconds: float = DEFAULT_APPROVAL_TTL_SECONDS,
        expires_at: Any = None,
        max_uses: Optional[int] = None,
        use_limit: Optional[int] = None,
        reason: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        now: Optional[datetime] = None,
    ) -> "ApprovalRequest":
        observed = now or utc_now()
        expiry = parse_datetime(expires_at)
        if expiry is None:
            expiry = observed + timedelta(seconds=max(1.0, float(ttl_seconds)))
        action_name = str(action or "").strip().upper()
        target_name = normalize_target(target) or str(target or "").strip().lower()
        mission_value = str(mission_id or "")
        goal_value = str(goal or "RECON").upper()
        kind_value = str(kind or "action").strip().lower()
        if use_limit is not None:
            if max_uses is not None and int(max_uses) != int(use_limit):
                raise ValueError("conflicting use_limit and max_uses")
            max_uses = use_limit
        if max_uses is None:
            max_uses = 1
        fingerprint = str(action_fingerprint or "").strip()
        if not fingerprint:
            fingerprint = compute_action_fingerprint(
                action_name,
                target_name,
                mission_id=mission_value,
                goal=goal_value,
                kind=kind_value,
            )
        return cls(
            approval_id=uuid.uuid4().hex,
            action=action_name,
            target=target_name,
            mission_id=mission_value,
            goal=goal_value,
            kind=kind_value,
            authorization_scope=str(authorization_scope or "action").strip().lower(),
            targets=[
                normalize_target(item) or str(item or "").strip().lower()
                for item in (targets or [])
                if str(item or "").strip()
            ],
            actions=[str(item).strip().upper() for item in (actions or []) if str(item).strip()],
            tier=str(tier or ""),
            composite=float(composite or 0.0),
            findings_hash=str(findings_hash or ""),
            mandate_id=str(mandate_id or ""),
            action_fingerprint=fingerprint,
            requested_by=str(requested_by or "pentx"),
            issued_at=format_datetime(observed),
            expires_at=format_datetime(expiry),
            use_limit=max(0, int(max_uses)),
            reason=str(reason or ""),
            metadata=dict(metadata or {}),
        )

    def computed_action_fingerprint(self) -> str:
        return compute_action_fingerprint(
            self.action,
            self.target,
            mission_id=self.mission_id,
            goal=self.goal,
            kind=self.kind,
        )

    def effective_status(self, now: Optional[datetime] = None) -> str:
        if self.status in (
            ApprovalStatus.DENIED.value,
            ApprovalStatus.REVOKED.value,
            ApprovalStatus.CONSUMED.value,
        ):
            return self.status
        expiry = parse_datetime(self.expires_at)
        if expiry is None or expiry <= (now or utc_now()):
            return ApprovalStatus.EXPIRED.value
        if (
            self.status == ApprovalStatus.APPROVED.value
            and self.max_uses > 0
            and self.use_count >= self.max_uses
        ):
            return ApprovalStatus.CONSUMED.value
        return self.status

    def is_active(self, now: Optional[datetime] = None) -> bool:
        return self.effective_status(now) in (
            ApprovalStatus.PENDING.value,
            ApprovalStatus.APPROVED.value,
        )

    def covers_action(self, action: Any) -> bool:
        if self.authorization_scope == "mission" or self.kind == "plan":
            return True
        wanted = str(action or "").strip().upper()
        if wanted and wanted in self.actions:
            return True
        return self.action == wanted

    def matches(
        self,
        *,
        action: Any = None,
        target: Any = None,
        mission_id: Optional[str] = None,
        goal: Optional[str] = None,
        kind: Optional[str] = None,
        mandate_id: Optional[str] = None,
        action_fingerprint: Optional[str] = None,
    ) -> bool:
        if action is not None and not self.covers_action(action):
            return False
        if target is not None:
            expected = normalize_target(target) or str(target or "").strip().lower()
            mission_scope = self.authorization_scope == "mission" or self.kind == "plan"
            if self.targets:
                if mission_scope:
                    allowed = [normalize_target(item) for item in self.targets]
                    if expected and not any(
                        expected == item or expected.endswith(f".{item}")
                        for item in allowed
                        if item
                    ):
                        return False
                elif expected not in self.targets:
                    return False
            elif mission_scope:
                if expected != self.target and not expected.endswith(f".{self.target}"):
                    return False
            elif self.target != expected:
                return False
        if mission_id is not None and self.mission_id != str(mission_id):
            return False
        if goal is not None and self.goal != str(goal).strip().upper():
            return False
        if kind is not None and self.kind != str(kind).lower():
            return False
        if mandate_id is not None and self.mandate_id != str(mandate_id):
            return False
        if (
            action_fingerprint is not None
            and self.action_fingerprint != str(action_fingerprint)
        ):
            return False
        return True

    def verify_binding(
        self,
        *,
        action: Any = None,
        target: Any = None,
        mission_id: Optional[str] = None,
        goal: Optional[str] = None,
        kind: Optional[str] = None,
        mandate_id: Optional[str] = None,
        action_fingerprint: Optional[str] = None,
    ) -> None:
        if self.mandate_id and mandate_id is None:
            raise ApprovalBindingError(
                "approval mandate_id does not match the decision context"
            )
        if not self.matches(
            action=action,
            target=target,
            mission_id=mission_id,
            goal=goal,
            kind=kind,
            mandate_id=mandate_id,
            action_fingerprint=action_fingerprint,
        ):
            if mandate_id is not None and self.mandate_id != str(mandate_id):
                raise ApprovalBindingError(
                    "approval mandate_id does not match the decision context"
                )
            raise ApprovalBindingError(
                "approval does not match the action or target context"
            )
        expected = self.computed_action_fingerprint()
        if not self.action_fingerprint or self.action_fingerprint != expected:
            raise ApprovalBindingError(
                "approval action_fingerprint does not match the action"
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "action": self.action,
            "target": self.target,
            "mission_id": self.mission_id,
            "goal": self.goal,
            "kind": self.kind,
            "authorization_scope": self.authorization_scope,
            "targets": list(self.targets),
            "actions": list(self.actions),
            "tier": self.tier,
            "composite": round(float(self.composite), 4),
            "findings_hash": self.findings_hash,
            "mandate_id": self.mandate_id,
            "action_fingerprint": self.action_fingerprint,
            "requested_by": self.requested_by,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "decision": self.decision,
            "use_limit": self.use_limit,
            "used_count": self.used_count,
            "last_used_at": self.last_used_at,
            "reason": self.reason,
            "decision_id": self.decision_id,
            "revoked_at": self.revoked_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ApprovalRequest":
        if not isinstance(raw, dict):
            raise ValueError("approval request must be an object")

        def _counter(canonical: str, legacy: str, default: int) -> int:
            has_canonical = canonical in raw
            has_legacy = legacy in raw
            if has_canonical and has_legacy:
                if raw[canonical] != raw[legacy]:
                    raise ValueError(
                        f"conflicting {canonical} and {legacy} counters"
                    )
            value = (
                raw[canonical]
                if has_canonical
                else raw.get(legacy, default)
            )
            if value is None or value == "":
                value = default
            if isinstance(value, bool):
                raise ValueError("approval counters must be integers")
            if isinstance(value, float) and not value.is_integer():
                raise ValueError("approval counters must be integers")
            try:
                parsed = int(value)
            except (TypeError, ValueError) as exc:
                raise ValueError("approval counters must be integers") from exc
            if parsed < 0:
                raise ValueError("approval counters must not be negative")
            return parsed

        has_issued = "issued_at" in raw
        has_requested = "requested_at" in raw
        if has_issued and has_requested:
            if str(raw["issued_at"]) != str(raw["requested_at"]):
                raise ValueError("conflicting issued_at and requested_at")
        issued = raw.get("issued_at") if has_issued else raw.get("requested_at", "")
        status_value = str(raw.get("status", ApprovalStatus.PENDING.value))
        if "decision" in raw:
            decision_value = str(raw.get("decision", "")).strip().lower()
        else:
            decision_value = {
                ApprovalStatus.APPROVED.value: "approve",
                ApprovalStatus.CONSUMED.value: "approve",
                ApprovalStatus.DENIED.value: "deny",
                ApprovalStatus.REVOKED.value: "revoke",
            }.get(status_value, "")
        max_uses = _counter("use_limit", "max_uses", 1)
        use_count = _counter("used_count", "use_count", 0)
        return cls(
            approval_id=str(raw["approval_id"]),
            action=str(raw.get("action", "")).strip().upper(),
            target=normalize_target(raw.get("target", "")),
            mission_id=str(raw.get("mission_id", "")),
            goal=str(raw.get("goal", "RECON")).upper(),
            kind=str(raw.get("kind", "action")).lower(),
            authorization_scope=str(raw.get("authorization_scope", "action")).lower(),
            targets=[str(item) for item in (raw.get("targets") or [])],
            actions=[str(item).upper() for item in (raw.get("actions") or [])],
            tier=str(raw.get("tier", "")),
            composite=float(raw.get("composite", 0.0) or 0.0),
            findings_hash=str(raw.get("findings_hash", "")),
            mandate_id=str(raw.get("mandate_id", "")),
            action_fingerprint=str(raw.get("action_fingerprint", "")),
            requested_by=str(raw.get("requested_by", "pentx")),
            requested_at=str(issued or ""),
            expires_at=str(raw.get("expires_at", "")),
            status=status_value,
            max_uses=max_uses,
            use_count=use_count,
            last_used_at=str(raw.get("last_used_at", "")),
            reason=str(raw.get("reason", "")),
            decision_id=str(raw.get("decision_id", "")),
            revoked_at=str(raw.get("revoked_at", "")),
            metadata=dict(raw.get("metadata") or {}),
            decision=decision_value,
        )


@dataclass
class ApprovalDecision:
    decision_id: str
    approval_id: str
    decision: str
    actor: str
    source: str = "operator"
    reason: str = ""
    decided_at: str = field(default_factory=lambda: format_datetime(utc_now()))
    expires_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "approval_id": self.approval_id,
            "decision": self.decision,
            "actor": self.actor,
            "source": self.source,
            "reason": self.reason,
            "decided_at": self.decided_at,
            "expires_at": self.expires_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ApprovalDecision":
        return cls(
            decision_id=str(raw["decision_id"]),
            approval_id=str(raw["approval_id"]),
            decision=str(raw.get("decision", "")).lower(),
            actor=str(raw.get("actor", "")),
            source=str(raw.get("source", "operator")),
            reason=str(raw.get("reason", "")),
            decided_at=str(raw.get("decided_at", "")),
            expires_at=str(raw.get("expires_at", "")),
            metadata=dict(raw.get("metadata", {})),
        )


class ApprovalLedger:
    """Append-only, hash-chained and fail-closed human approval ledger."""

    def __init__(self, path: Any, *, clock: Optional[Callable[[], datetime]] = None):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.clock = clock or utc_now
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextlib.contextmanager
    def _file_lock(self):
        handle = self.lock_path.open("a+")
        try:
            try:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            except (ImportError, OSError):
                pass
            yield
        finally:
            try:
                try:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except (ImportError, OSError):
                    pass
            finally:
                handle.close()

    @staticmethod
    def _canonical(payload: Dict[str, Any]) -> str:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)

    @classmethod
    def _record_hash(
        cls,
        event: Dict[str, Any],
        prev_hash: str,
        *,
        hash_field: str = "hash",
    ) -> str:
        core = {
            key: value
            for key, value in event.items()
            if key != hash_field
        }
        payload = prev_hash + cls._canonical(core)
        return hashlib.sha256(payload.encode()).hexdigest()

    @staticmethod
    def _request_shape_errors(
        raw_request: Dict[str, Any],
        index: int,
    ) -> List[str]:
        errors: List[str] = []
        keys = set(raw_request)
        missing = sorted(REQUEST_FIELDS_V2 - keys)
        unknown = sorted(keys - REQUEST_FIELDS_V2)
        legacy = sorted(keys & LEGACY_REQUEST_FIELDS)
        other = sorted(keys - REQUEST_FIELDS_V2 - LEGACY_REQUEST_FIELDS)
        if missing:
            errors.append(
                f"record {index} request is missing v2 fields: {missing}"
            )
        if legacy:
            errors.append(
                f"record {index} request uses legacy v1 fields: {legacy}"
            )
        if other:
            errors.append(
                f"record {index} request has unknown fields: {other}"
            )
        return errors

    @staticmethod
    def _request_errors(request: ApprovalRequest, index: int) -> List[str]:
        errors: List[str] = []
        if not request.approval_id:
            errors.append(f"record {index} has no approval id")
        if not request.action:
            errors.append(f"record {index} has no action")
        if not request.target:
            errors.append(f"record {index} has no target")
        if not request.action_fingerprint:
            errors.append(f"record {index} has no action fingerprint")
        if request.status not in {item.value for item in ApprovalStatus}:
            errors.append(f"record {index} has invalid approval status")
        if request.use_count < 0 or request.max_uses < 0:
            errors.append(f"record {index} has negative use counters")
        if request.max_uses > 0 and request.use_count > request.max_uses:
            errors.append(f"record {index} exceeds its use limit")
        if parse_datetime(request.issued_at) is None:
            errors.append(f"record {index} has invalid issued_at")
        if parse_datetime(request.expires_at) is None:
            errors.append(f"record {index} has invalid expires_at")
        if request.decision not in DECISION_VALUES_V2:
            errors.append(f"record {index} has invalid decision state")
        expected_decision = {
            ApprovalStatus.PENDING.value: "",
            ApprovalStatus.APPROVED.value: "approve",
            ApprovalStatus.DENIED.value: "deny",
            ApprovalStatus.REVOKED.value: "revoke",
            ApprovalStatus.CONSUMED.value: "approve",
        }.get(request.status)
        if expected_decision is not None and request.decision != expected_decision:
            errors.append(f"record {index} decision state does not match status")
        if request.revoked_at and parse_datetime(request.revoked_at) is None:
            errors.append(f"record {index} has invalid revoked_at")
        if (
            request.status == ApprovalStatus.REVOKED.value
            and not request.revoked_at
        ):
            errors.append(f"record {index} is revoked without revoked_at")
        if (
            request.status == ApprovalStatus.CONSUMED.value
            and (request.max_uses <= 0 or request.use_count < request.max_uses)
        ):
            errors.append(f"record {index} is consumed before its use limit")
        if (
            request.status == ApprovalStatus.APPROVED.value
            and request.max_uses > 0
            and request.use_count >= request.max_uses
        ):
            errors.append(f"record {index} is approved at its use limit")
        if (
            request.status
            in {
                ApprovalStatus.APPROVED.value,
                ApprovalStatus.DENIED.value,
                ApprovalStatus.REVOKED.value,
                ApprovalStatus.CONSUMED.value,
            }
            and not request.decision_id
        ):
            errors.append(f"record {index} has no decision id")
        if (
            request.status == ApprovalStatus.PENDING.value
            and request.decision_id
        ):
            errors.append(f"record {index} pending approval has a decision id")
        return errors

    @classmethod
    def _inspect_text(
        cls,
        text: str,
        *,
        schema_version: int = SCHEMA_VERSION,
    ) -> tuple[List[Dict[str, Any]], List[str], Dict[str, ApprovalRequest]]:
        events: List[Dict[str, Any]] = []
        errors: List[str] = []
        requests: Dict[str, ApprovalRequest] = {}
        hash_field = "hash" if schema_version == SCHEMA_VERSION else "record_hash"
        prev_hash = ""
        for index, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except Exception as exc:
                errors.append(f"record {index} invalid JSON: {exc}")
                continue
            if not isinstance(event, dict):
                errors.append(f"record {index} is not an object")
                continue
            if schema_version == SCHEMA_VERSION and "record_hash" in event:
                errors.append(
                    f"record {index} contains legacy record_hash field"
                )
            expected = cls._record_hash(
                event,
                prev_hash,
                hash_field=hash_field,
            )
            actual = str(event.get(hash_field, ""))
            if actual != expected:
                errors.append(f"record {index} hash mismatch")
            if str(event.get("prev_hash", "")) != prev_hash:
                errors.append(f"record {index} prev_hash mismatch")
            if event.get("schema_version") != schema_version:
                legacy_hint = ""
                if (
                    schema_version == SCHEMA_VERSION
                    and event.get("schema_version") == LEGACY_SCHEMA_VERSION
                ):
                    legacy_hint = (
                        " (ledger v1 requires explicit migration with "
                        "migrate_v1_to_v2)"
                    )
                errors.append(
                    f"record {index} unsupported schema version: "
                    f"{event.get('schema_version')!r}{legacy_hint}"
                )
            event_type = str(event.get("type", ""))
            if event_type not in ("created", "decision", "used"):
                errors.append(f"record {index} has invalid event type")
            event_time = parse_datetime(event.get("at"))
            if event_time is None:
                errors.append(f"record {index} has invalid timestamp")
            raw_request = event.get("request")
            if not isinstance(raw_request, dict):
                errors.append(f"record {index} has no request object")
                prev_hash = actual
                continue
            if schema_version == SCHEMA_VERSION:
                errors.extend(cls._request_shape_errors(raw_request, index))
            try:
                request = ApprovalRequest.from_dict(raw_request)
            except Exception as exc:
                errors.append(f"record {index} has invalid request: {exc}")
                prev_hash = actual
                continue
            errors.extend(cls._request_errors(request, index))
            previous = requests.get(request.approval_id)
            if previous is not None:
                for field_name in (
                    "action",
                    "target",
                    "mission_id",
                    "goal",
                    "kind",
                    "authorization_scope",
                    "targets",
                    "actions",
                    "tier",
                    "composite",
                    "findings_hash",
                    "mandate_id",
                    "action_fingerprint",
                    "requested_by",
                    "issued_at",
                    "use_limit",
                ):
                    if getattr(request, field_name) != getattr(previous, field_name):
                        errors.append(
                            f"record {index} changes immutable field {field_name}"
                        )
            if event_type == "created":
                if previous is not None:
                    errors.append(f"record {index} repeats approval id")
                if request.status != ApprovalStatus.PENDING.value:
                    errors.append(f"record {index} creates a non-pending approval")
                if request.use_count != 0:
                    errors.append(f"record {index} creates a used approval")
                if request.revoked_at:
                    errors.append(f"record {index} creates a revoked approval")
            elif event_type == "decision":
                raw_decision = event.get("decision")
                if not isinstance(raw_decision, dict):
                    errors.append(f"record {index} has no decision object")
                else:
                    decision_id = str(raw_decision.get("decision_id", ""))
                    choice = str(raw_decision.get("decision", "")).lower()
                    if not decision_id:
                        errors.append(f"record {index} has no decision id")
                    if str(raw_decision.get("approval_id", "")) != request.approval_id:
                        errors.append(f"record {index} decision approval id mismatch")
                    if choice not in ("approve", "deny", "revoke"):
                        errors.append(f"record {index} has invalid decision: {choice}")
                    if not str(raw_decision.get("actor", "")).strip():
                        errors.append(f"record {index} decision has no actor")
                    if parse_datetime(raw_decision.get("decided_at")) is None:
                        errors.append(f"record {index} decision has invalid decided_at")
                    if request.decision_id != decision_id:
                        errors.append(f"record {index} decision id does not match request")
                    if request.decision != choice:
                        errors.append(f"record {index} decision state mismatch")
                    if previous is None:
                        errors.append(f"record {index} decides an unknown approval")
                    else:
                        old_status = previous.effective_status(event_time)
                        if old_status not in (
                            ApprovalStatus.PENDING.value,
                            ApprovalStatus.APPROVED.value,
                        ):
                            errors.append(
                                f"record {index} decides a terminal approval: {old_status}"
                            )
                        if request.use_count != previous.use_count:
                            errors.append(f"record {index} changes use count on decision")
                        if choice != "revoke" and request.revoked_at != previous.revoked_at:
                            errors.append(
                                f"record {index} changes revoked_at outside revoke"
                            )
                        if choice == "approve":
                            if old_status != ApprovalStatus.PENDING.value:
                                errors.append(f"record {index} approves a non-pending approval")
                            if request.status != ApprovalStatus.APPROVED.value:
                                errors.append(f"record {index} approve transition mismatch")
                            expiry = parse_datetime(previous.expires_at)
                            if (
                                expiry is not None
                                and event_time is not None
                                and expiry <= event_time
                            ):
                                errors.append(f"record {index} approves an expired approval")
                        elif choice == "deny":
                            if old_status != ApprovalStatus.PENDING.value:
                                errors.append(f"record {index} denies a non-pending approval")
                            if request.status != ApprovalStatus.DENIED.value:
                                errors.append(f"record {index} deny transition mismatch")
                        elif choice == "revoke":
                            if old_status not in (
                                ApprovalStatus.PENDING.value,
                                ApprovalStatus.APPROVED.value,
                            ):
                                errors.append(f"record {index} revokes a terminal approval")
                            if request.status != ApprovalStatus.REVOKED.value:
                                errors.append(f"record {index} revoke transition mismatch")
                            if parse_datetime(request.revoked_at) is None:
                                errors.append(f"record {index} revoke has no revoked_at")
            elif event_type == "used":
                if previous is None:
                    errors.append(f"record {index} uses an unknown approval")
                else:
                    old_status = previous.effective_status(event_time)
                    if old_status != ApprovalStatus.APPROVED.value:
                        errors.append(
                            f"record {index} uses a non-approved approval: {old_status}"
                        )
                    if request.use_count != previous.use_count + 1:
                        errors.append(f"record {index} use count is not monotonic")
                    expected_status = (
                        ApprovalStatus.CONSUMED.value
                        if previous.max_uses > 0
                        and request.use_count >= previous.max_uses
                        else ApprovalStatus.APPROVED.value
                    )
                    if request.status != expected_status:
                        errors.append(f"record {index} use transition mismatch")
                    if not str(request.last_used_at):
                        errors.append(f"record {index} use has no last_used_at")
                    if request.decision != previous.decision:
                        errors.append(f"record {index} changes decision state on use")
                    if request.revoked_at != previous.revoked_at:
                        errors.append(f"record {index} changes revoked_at on use")
            requests[request.approval_id] = request
            events.append(event)
            prev_hash = actual
        return events, errors, requests

    def _inspect_file_locked(
        self,
    ) -> tuple[List[Dict[str, Any]], List[str], Dict[str, ApprovalRequest]]:
        if not self.path.exists():
            return [], [], {}
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return [], [f"ledger unreadable: {exc}"], {}
        return self._inspect_text(text, schema_version=SCHEMA_VERSION)

    def _load_locked(
        self,
    ) -> tuple[List[Dict[str, Any]], Dict[str, ApprovalRequest]]:
        events, errors, requests = self._inspect_file_locked()
        if errors:
            raise ApprovalIntegrityError(errors[0])
        return events, requests

    def assert_integrity(self) -> None:
        with self._lock:
            with self._file_lock():
                self._load_locked()

    def _append_locked(
        self,
        event: Dict[str, Any],
        events: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> None:
        if events is None:
            events, _ = self._load_locked()
        prev_hash = str(events[-1].get("hash", "")) if events else ""
        event = dict(event)
        event.pop("record_hash", None)
        event["schema_version"] = SCHEMA_VERSION
        event["prev_hash"] = prev_hash
        event["hash"] = self._record_hash(event, prev_hash, hash_field="hash")
        needs_newline = False
        if self.path.exists() and self.path.stat().st_size > 0:
            with self.path.open("rb") as probe:
                probe.seek(-1, os.SEEK_END)
                needs_newline = probe.read(1) != b"\n"
        with self.path.open("a") as handle:
            if needs_newline:
                handle.write("\n")
            handle.write(self._canonical(event) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def create(self, request: ApprovalRequest) -> ApprovalRequest:
        errors = self._request_errors(request, 0)
        if errors:
            raise ValueError(f"invalid approval request: {errors[0]}")
        if request.status != ApprovalStatus.PENDING.value:
            raise ValueError("new approval request must be pending")
        if request.use_count != 0:
            raise ValueError("new approval request must have no uses")
        with self._lock:
            with self._file_lock():
                events, requests = self._load_locked()
                if request.approval_id in requests:
                    raise ApprovalConflict(f"approval already exists: {request.approval_id}")
                record = {
                    "type": "created",
                    "at": format_datetime(self.clock()),
                    "request": request.to_dict(),
                }
                self._append_locked(record, events)
        return ApprovalRequest.from_dict(request.to_dict())

    def get(self, approval_id: str) -> Optional[ApprovalRequest]:
        with self._lock:
            with self._file_lock():
                _, requests = self._load_locked()
                request = requests.get(str(approval_id))
        if request is None:
            return None
        request.status = request.effective_status(self.clock())
        return request

    def list(
        self,
        *,
        status: Optional[str] = None,
        mission_id: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> List[ApprovalRequest]:
        with self._lock:
            with self._file_lock():
                _, snapshot = self._load_locked()
                requests = list(snapshot.values())
        observed = self.clock()
        rows = []
        for request in requests:
            request.status = request.effective_status(observed)
            if status is not None and request.status != str(status).lower():
                continue
            if mission_id is not None and request.mission_id != str(mission_id):
                continue
            if kind is not None and request.kind != str(kind).lower():
                continue
            rows.append(request)
        rows.sort(key=lambda item: item.requested_at)
        return rows

    def find_matching(
        self,
        *,
        action: Any = None,
        target: Any = None,
        mission_id: Optional[str] = None,
        goal: Optional[str] = None,
        kind: Optional[str] = None,
        mandate_id: Optional[str] = None,
        action_fingerprint: Optional[str] = None,
        statuses: Iterable[str] = (
            ApprovalStatus.PENDING.value,
            ApprovalStatus.APPROVED.value,
        ),
    ) -> Optional[ApprovalRequest]:
        allowed = {str(item).lower() for item in statuses}
        with self._lock:
            with self._file_lock():
                _, snapshot = self._load_locked()
                requests = list(snapshot.values())
        observed = self.clock()
        matches = [
            request
            for request in requests
            if request.effective_status(observed) in allowed
            and request.matches(
                action=action,
                target=target,
                mission_id=mission_id,
                goal=goal,
                kind=kind,
                mandate_id=mandate_id,
                action_fingerprint=action_fingerprint,
            )
        ]
        if not matches:
            return None
        matches.sort(key=lambda item: item.requested_at)
        result = matches[-1]
        result.status = result.effective_status(observed)
        return result

    def find_plan(self, mission_id: str, *, target: Any = None, goal: Optional[str] = None):
        return self.find_matching(
            action="PLAN",
            target=target,
            mission_id=mission_id,
            goal=goal,
            kind="plan",
            statuses=(ApprovalStatus.APPROVED.value,),
        )

    def decide(
        self,
        approval_id: str,
        decision: str,
        *,
        actor: str,
        source: str = "operator",
        reason: str = "",
        expires_at: Any = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ApprovalRequest:
        choice = str(decision or "").strip().lower()
        if choice not in ("approve", "deny", "revoke"):
            raise ValueError("decision must be approve, deny or revoke")
        if not str(actor or "").strip():
            raise ValueError("actor is required")
        now = self.clock()
        with self._lock:
            with self._file_lock():
                events, requests = self._load_locked()
                request = requests.get(str(approval_id))
                if request is None:
                    raise ApprovalNotFound(f"approval not found: {approval_id}")
                current_status = request.effective_status(now)
                if choice == "approve":
                    if current_status == ApprovalStatus.EXPIRED.value:
                        raise ApprovalExpired(
                            f"approval is expired: {approval_id}"
                        )
                    if current_status in (
                        ApprovalStatus.DENIED.value,
                        ApprovalStatus.REVOKED.value,
                        ApprovalStatus.CONSUMED.value,
                    ):
                        raise ApprovalConflict(
                            f"approval is {current_status}: {approval_id}"
                        )
                    if request.status != ApprovalStatus.PENDING.value:
                        raise ApprovalConflict(
                            f"approval is already {current_status}: {approval_id}"
                        )
                    if expires_at not in (None, ""):
                        expiry = parse_datetime(expires_at)
                        if expiry is None:
                            raise ValueError("expires_at must be a valid timestamp")
                        if expiry <= now:
                            raise ApprovalExpired(
                                f"approval expiry is in the past: {approval_id}"
                            )
                        request.expires_at = format_datetime(expiry)
                    request.status = ApprovalStatus.APPROVED.value
                elif choice == "deny":
                    if request.status != ApprovalStatus.PENDING.value or current_status not in (
                        ApprovalStatus.PENDING.value,
                    ):
                        raise ApprovalConflict(
                            f"approval cannot be denied while {current_status}: {approval_id}"
                        )
                    request.status = ApprovalStatus.DENIED.value
                else:
                    if request.status not in (
                        ApprovalStatus.PENDING.value,
                        ApprovalStatus.APPROVED.value,
                    ) or current_status not in (
                        ApprovalStatus.PENDING.value,
                        ApprovalStatus.APPROVED.value,
                    ):
                        raise ApprovalConflict(
                            f"approval cannot be revoked while {current_status}: {approval_id}"
                        )
                    request.status = ApprovalStatus.REVOKED.value
                    request.revoked_at = format_datetime(now)
                record = ApprovalDecision(
                    decision_id=uuid.uuid4().hex,
                    approval_id=request.approval_id,
                    decision=choice,
                    actor=str(actor),
                    source=str(source or "operator"),
                    reason=str(reason or ""),
                    decided_at=format_datetime(now),
                    expires_at=request.expires_at,
                    metadata=dict(metadata or {}),
                )
                request.decision_id = record.decision_id
                request.decision = choice
                event = {
                    "type": "decision",
                    "at": format_datetime(now),
                    "request": request.to_dict(),
                    "decision": record.to_dict(),
                }
                self._append_locked(event, events)
        return ApprovalRequest.from_dict(request.to_dict())

    def revoke(
        self,
        approval_id: str,
        *,
        actor: str,
        reason: str = "",
        source: str = "operator",
    ) -> ApprovalRequest:
        return self.decide(
            approval_id,
            "revoke",
            actor=actor,
            reason=reason,
            source=source,
        )

    def consume(
        self,
        approval_id: str,
        *,
        action: Any = None,
        target: Any = None,
        mission_id: Optional[str] = None,
        goal: Optional[str] = None,
        mandate_id: Optional[str] = None,
        action_fingerprint: Optional[str] = None,
        actor: str = "pentx",
    ) -> ApprovalRequest:
        now = self.clock()
        with self._lock:
            with self._file_lock():
                events, requests = self._load_locked()
                request = requests.get(str(approval_id))
                if request is None:
                    raise ApprovalNotFound(f"approval not found: {approval_id}")
                current_status = request.effective_status(now)
                if current_status == ApprovalStatus.EXPIRED.value:
                    raise ApprovalExpired(f"approval is expired: {approval_id}")
                if current_status == ApprovalStatus.CONSUMED.value or (
                    request.max_uses > 0 and request.use_count >= request.max_uses
                ):
                    raise ApprovalConflict(f"approval is already consumed: {approval_id}")
                if current_status != ApprovalStatus.APPROVED.value:
                    raise ApprovalConflict(
                        f"approval is {current_status}: {approval_id}"
                    )
                if request.mandate_id and mandate_id is None:
                    raise ApprovalBindingError(
                        "approval mandate_id does not match the decision context"
                    )
                request.verify_binding(
                    action=action,
                    target=target,
                    mission_id=mission_id,
                    goal=goal,
                    mandate_id=mandate_id,
                    action_fingerprint=action_fingerprint,
                )
                request.use_count += 1
                request.last_used_at = format_datetime(now)
                if request.max_uses > 0 and request.use_count >= request.max_uses:
                    request.status = ApprovalStatus.CONSUMED.value
                else:
                    request.status = ApprovalStatus.APPROVED.value
                event = {
                    "type": "used",
                    "at": format_datetime(now),
                    "actor": str(actor or "pentx"),
                    "request": request.to_dict(),
                }
                self._append_locked(event, events)
        return ApprovalRequest.from_dict(request.to_dict())

    def verify_chain(self) -> List[str]:
        with self._lock:
            with self._file_lock():
                _, errors, _ = self._inspect_file_locked()
        return errors

    def migrate_v1_to_v2(
        self,
        target_path: Optional[Any] = None,
        *,
        backup: bool = True,
    ) -> Path:
        source = self.path if isinstance(self, ApprovalLedger) else Path(self)
        return migrate_ledger_v1_to_v2(
            source,
            target_path,
            backup=backup,
        )

    migrate = migrate_v1_to_v2


def inspect_approval_ledger_readonly(
    path: Any,
) -> tuple[List[Dict[str, Any]], List[str], Dict[str, ApprovalRequest]]:
    """Inspect an approval ledger without locks, directories, or chmod."""

    candidate = Path(path)
    if not candidate.exists():
        return [], [], {}
    try:
        text = candidate.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"ledger unreadable: {exc}"], {}
    return ApprovalLedger._inspect_text(text, schema_version=SCHEMA_VERSION)


def _write_ledger_atomic(destination: Path, text: str) -> None:
    try:
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise ApprovalIntegrityError(
            f"cannot prepare ledger directory {destination.parent}: {exc}"
        ) from exc
    fd = -1
    tmp_name: Optional[str] = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".approvals-",
            dir=str(destination.parent),
        )
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, destination)
        tmp_name = None
        os.chmod(destination, 0o600)
        try:
            dir_fd = os.open(str(destination.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise ApprovalIntegrityError(
            f"cannot write approval ledger {destination}: {exc}"
        ) from exc


def migrate_ledger_v1_to_v2(
    path: Any,
    target_path: Optional[Any] = None,
    *,
    backup: bool = True,
) -> Path:
    """Explicitly migrate a valid v1 approval ledger to the v2 format.

    Reading a v1 ledger through ``ApprovalLedger`` always fails closed.  This
    function verifies the v1 chain first, rewrites every event with v2 fields
    and hashes, validates the result, and writes atomically.  An in-place
    migration keeps a ``.v1.bak`` backup by default.
    """

    source = Path(path).expanduser()
    destination = (
        Path(target_path).expanduser()
        if target_path is not None
        else source
    )
    if not source.exists():
        raise FileNotFoundError(f"approval ledger not found: {source}")
    try:
        info = source.lstat()
    except OSError as exc:
        raise ApprovalIntegrityError(
            f"cannot inspect ledger {source}: {exc}"
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ApprovalIntegrityError(
            f"ledger {source} must be a regular file"
        )
    try:
        text = source.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ApprovalIntegrityError(
            f"cannot read ledger {source}: {exc}"
        ) from exc
    parsed: List[Dict[str, Any]] = []
    versions: set = set()
    for index, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except Exception as exc:
            raise ApprovalIntegrityError(
                f"record {index} invalid JSON: {exc}"
            ) from exc
        if not isinstance(event, dict):
            raise ApprovalIntegrityError(f"record {index} is not an object")
        schema = event.get("schema_version")
        if isinstance(schema, bool) or not isinstance(schema, int):
            raise ApprovalIntegrityError(
                f"record {index} has invalid schema version: {schema!r}"
            )
        versions.add(schema)
        parsed.append(event)
    validator = ApprovalLedger(source)
    if not parsed:
        if destination != source:
            _write_ledger_atomic(destination, "")
        return destination
    if versions == {SCHEMA_VERSION}:
        _, errors, _ = validator._inspect_text(
            text,
            schema_version=SCHEMA_VERSION,
        )
        if errors:
            raise ApprovalIntegrityError(errors[0])
        if destination != source:
            _write_ledger_atomic(destination, text)
        return destination
    if versions != {LEGACY_SCHEMA_VERSION}:
        rendered = ", ".join(str(item) for item in sorted(versions))
        raise ApprovalIntegrityError(
            f"cannot migrate ledger with schema versions {rendered}; "
            f"expected only v{LEGACY_SCHEMA_VERSION}"
        )
    events, errors, _ = validator._inspect_text(
        text,
        schema_version=LEGACY_SCHEMA_VERSION,
    )
    if errors:
        raise ApprovalIntegrityError(f"v1 ledger is invalid: {errors[0]}")
    converted_lines: List[str] = []
    prev_hash = ""
    for event in events:
        raw_request = event.get("request")
        if not isinstance(raw_request, dict):
            raise ApprovalIntegrityError("v1 ledger event has no request object")
        try:
            request = ApprovalRequest.from_dict(raw_request)
        except Exception as exc:
            raise ApprovalIntegrityError(
                f"v1 ledger request is invalid: {exc}"
            ) from exc
        converted = {
            key: copy.deepcopy(value)
            for key, value in event.items()
            if key not in {"record_hash", "prev_hash", "schema_version", "hash"}
        }
        converted["schema_version"] = SCHEMA_VERSION
        converted["prev_hash"] = prev_hash
        converted["request"] = request.to_dict()
        converted["hash"] = validator._record_hash(
            converted,
            prev_hash,
            hash_field="hash",
        )
        prev_hash = converted["hash"]
        converted_lines.append(validator._canonical(converted))
    converted_text = "\n".join(converted_lines) + "\n"
    _, converted_errors, _ = validator._inspect_text(
        converted_text,
        schema_version=SCHEMA_VERSION,
    )
    if converted_errors:
        raise ApprovalIntegrityError(
            f"migrated ledger failed validation: {converted_errors[0]}"
        )
    if destination == source and backup:
        backup_path = source.with_name(source.name + ".v1.bak")
        if not backup_path.exists():
            _write_ledger_atomic(backup_path, text)
    _write_ledger_atomic(destination, converted_text)
    return destination


migrate_v1_to_v2 = migrate_ledger_v1_to_v2
migrate_ledger = migrate_ledger_v1_to_v2


class ApprovalChannel(ABC):
    def assert_integrity(self) -> None:
        return None

    @abstractmethod
    def request(self, request: ApprovalRequest) -> ApprovalRequest:
        raise NotImplementedError

    @abstractmethod
    def get(self, approval_id: str) -> Optional[ApprovalRequest]:
        raise NotImplementedError

    @abstractmethod
    def list(self, **kwargs: Any) -> List[ApprovalRequest]:
        raise NotImplementedError

    @abstractmethod
    def find_matching(self, **kwargs: Any) -> Optional[ApprovalRequest]:
        raise NotImplementedError

    @abstractmethod
    def decide(self, approval_id: str, decision: str, **kwargs: Any) -> ApprovalRequest:
        raise NotImplementedError

    @abstractmethod
    def revoke(self, approval_id: str, **kwargs: Any) -> ApprovalRequest:
        raise NotImplementedError

    @abstractmethod
    def consume(self, approval_id: str, **kwargs: Any) -> ApprovalRequest:
        raise NotImplementedError


class LocalApprovalChannel(ApprovalChannel):
    def __init__(self, ledger: ApprovalLedger):
        self.ledger = ledger

    def assert_integrity(self) -> None:
        self.ledger.assert_integrity()

    def request(self, request: ApprovalRequest) -> ApprovalRequest:
        existing = self.ledger.find_matching(
            action=request.action,
            target=request.target,
            mission_id=request.mission_id or None,
            goal=request.goal or None,
            kind=request.kind or None,
            mandate_id=str(request.mandate_id),
            action_fingerprint=str(request.action_fingerprint),
        )
        if existing is not None:
            return existing
        return self.ledger.create(request)

    def get(self, approval_id: str) -> Optional[ApprovalRequest]:
        return self.ledger.get(approval_id)

    def list(self, **kwargs: Any) -> List[ApprovalRequest]:
        return self.ledger.list(**kwargs)

    def find_matching(self, **kwargs: Any) -> Optional[ApprovalRequest]:
        return self.ledger.find_matching(**kwargs)

    def decide(self, approval_id: str, decision: str, **kwargs: Any) -> ApprovalRequest:
        return self.ledger.decide(approval_id, decision, **kwargs)

    def revoke(self, approval_id: str, **kwargs: Any) -> ApprovalRequest:
        return self.ledger.revoke(approval_id, **kwargs)

    def consume(self, approval_id: str, **kwargs: Any) -> ApprovalRequest:
        return self.ledger.consume(approval_id, **kwargs)
