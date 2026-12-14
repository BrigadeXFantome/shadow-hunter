#!/usr/bin/env python3
"""Human approval journal for pentx.

The journal coordinates the operator UI/API and the running mission, and keeps
an audit trail.  It is deliberately not an authorization gate: once a human has
approved a plan or an action, later journal state (expiry, use count, chain
integrity) cannot revoke or refuse that decision.  Only an explicit human
revocation can do that.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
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


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    REVOKED = "revoked"
    CONSUMED = "consumed"  # retained for old journals; never blocks execution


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


@dataclass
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
    requested_by: str = "pentx"
    requested_at: str = field(default_factory=lambda: format_datetime(utc_now()))
    expires_at: str = ""
    status: str = ApprovalStatus.PENDING.value
    max_uses: int = 1
    use_count: int = 0
    last_used_at: str = ""
    reason: str = ""
    decision_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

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
        requested_by: str = "pentx",
        ttl_seconds: float = DEFAULT_APPROVAL_TTL_SECONDS,
        expires_at: Any = None,
        max_uses: int = 1,
        reason: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        now: Optional[datetime] = None,
    ) -> "ApprovalRequest":
        observed = now or utc_now()
        expiry = parse_datetime(expires_at)
        if expiry is None:
            expiry = observed + timedelta(seconds=max(1.0, float(ttl_seconds)))
        return cls(
            approval_id=uuid.uuid4().hex,
            action=str(action or "").strip().upper(),
            target=normalize_target(target) or str(target or "").strip().lower(),
            mission_id=str(mission_id or ""),
            goal=str(goal or "RECON").upper(),
            kind=str(kind or "action").strip().lower(),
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
            requested_by=str(requested_by or "pentx"),
            requested_at=format_datetime(observed),
            expires_at=format_datetime(expiry),
            max_uses=max(1, int(max_uses)),
            reason=str(reason or ""),
            metadata=dict(metadata or {}),
        )

    def effective_status(self, now: Optional[datetime] = None) -> str:
        if self.status in (
            ApprovalStatus.APPROVED.value,
            ApprovalStatus.DENIED.value,
            ApprovalStatus.REVOKED.value,
            ApprovalStatus.CONSUMED.value,
        ):
            return self.status
        expiry = parse_datetime(self.expires_at)
        if expiry is not None and expiry <= (now or utc_now()):
            return ApprovalStatus.EXPIRED.value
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
        return True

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
            "requested_by": self.requested_by,
            "requested_at": self.requested_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "max_uses": self.max_uses,
            "use_count": self.use_count,
            "last_used_at": self.last_used_at,
            "reason": self.reason,
            "decision_id": self.decision_id,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ApprovalRequest":
        return cls(
            approval_id=str(raw["approval_id"]),
            action=str(raw.get("action", "")).strip().upper(),
            target=normalize_target(raw.get("target", "")),
            mission_id=str(raw.get("mission_id", "")),
            goal=str(raw.get("goal", "RECON")).upper(),
            kind=str(raw.get("kind", "action")).lower(),
            authorization_scope=str(raw.get("authorization_scope", "action")).lower(),
            targets=[str(item) for item in raw.get("targets", [])],
            actions=[str(item).upper() for item in raw.get("actions", [])],
            tier=str(raw.get("tier", "")),
            composite=float(raw.get("composite", 0.0) or 0.0),
            findings_hash=str(raw.get("findings_hash", "")),
            requested_by=str(raw.get("requested_by", "pentx")),
            requested_at=str(raw.get("requested_at", "")),
            expires_at=str(raw.get("expires_at", "")),
            status=str(raw.get("status", ApprovalStatus.PENDING.value)),
            max_uses=max(1, int(raw.get("max_uses", 1) or 1)),
            use_count=max(0, int(raw.get("use_count", 0) or 0)),
            last_used_at=str(raw.get("last_used_at", "")),
            reason=str(raw.get("reason", "")),
            decision_id=str(raw.get("decision_id", "")),
            metadata=dict(raw.get("metadata", {})),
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
    """Append-only human decision journal.

    The hash chain is useful for auditing but is not a gate.  Corrupt or absent
    journal entries cannot invalidate a human authorization already delivered
    to the mission; they only degrade the audit trail.
    """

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

    def _record_hash(self, event: Dict[str, Any], prev_hash: str) -> str:
        core = {key: value for key, value in event.items() if key != "record_hash"}
        payload = prev_hash + self._canonical(core)
        return hashlib.sha256(payload.encode()).hexdigest()

    def _read_locked(self, *, strict: bool = False) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        events: List[Dict[str, Any]] = []
        for index, line in enumerate(self.path.read_text(errors="replace").splitlines()):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except Exception as exc:
                if strict:
                    raise ApprovalError(
                        f"invalid approval record at line {index + 1}: {exc}"
                    ) from exc
                continue
            if isinstance(event, dict):
                events.append(event)
            elif strict:
                raise ApprovalError(f"invalid approval record at line {index + 1}")
        return events

    def _snapshot_locked(self, events: Sequence[Dict[str, Any]]) -> Dict[str, ApprovalRequest]:
        requests: Dict[str, ApprovalRequest] = {}
        for event in events:
            raw = event.get("request")
            if not isinstance(raw, dict):
                continue
            try:
                request = ApprovalRequest.from_dict(raw)
            except Exception:
                continue
            requests[request.approval_id] = request
        return requests

    def _append_locked(self, event: Dict[str, Any]) -> None:
        events = self._read_locked(strict=False)
        prev_hash = str(events[-1].get("record_hash", "")) if events else ""
        event = dict(event)
        event["prev_hash"] = prev_hash
        event["record_hash"] = self._record_hash(event, prev_hash)
        with self.path.open("a") as handle:
            handle.write(self._canonical(event) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def create(self, request: ApprovalRequest) -> ApprovalRequest:
        with self._lock:
            with self._file_lock():
                requests = self._snapshot_locked(self._read_locked())
                if request.approval_id in requests:
                    raise ApprovalConflict(f"approval already exists: {request.approval_id}")
                record = {
                    "type": "created",
                    "at": format_datetime(self.clock()),
                    "request": request.to_dict(),
                }
                self._append_locked(record)
        return ApprovalRequest.from_dict(request.to_dict())

    def get(self, approval_id: str) -> Optional[ApprovalRequest]:
        with self._lock:
            with self._file_lock():
                request = self._snapshot_locked(self._read_locked()).get(str(approval_id))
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
                requests = list(self._snapshot_locked(self._read_locked()).values())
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
        statuses: Iterable[str] = (
            ApprovalStatus.PENDING.value,
            ApprovalStatus.APPROVED.value,
        ),
    ) -> Optional[ApprovalRequest]:
        allowed = {str(item).lower() for item in statuses}
        with self._lock:
            with self._file_lock():
                requests = list(self._snapshot_locked(self._read_locked()).values())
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
                requests = self._snapshot_locked(self._read_locked())
                request = requests.get(str(approval_id))
                if request is None:
                    raise ApprovalNotFound(f"approval not found: {approval_id}")
                if request.status in (
                    ApprovalStatus.DENIED.value,
                    ApprovalStatus.REVOKED.value,
                ):
                    raise ApprovalConflict(f"approval is {request.status}: {approval_id}")
                if choice == "approve":
                    request.status = ApprovalStatus.APPROVED.value
                elif choice == "deny":
                    request.status = ApprovalStatus.DENIED.value
                else:
                    request.status = ApprovalStatus.REVOKED.value
                record = ApprovalDecision(
                    decision_id=uuid.uuid4().hex,
                    approval_id=request.approval_id,
                    decision=choice,
                    actor=str(actor),
                    source=str(source or "operator"),
                    reason=str(reason or ""),
                    decided_at=format_datetime(now),
                    expires_at=str(expires_at or request.expires_at),
                    metadata=dict(metadata or {}),
                )
                request.decision_id = record.decision_id
                if expires_at:
                    request.expires_at = str(expires_at)
                event = {
                    "type": "decision",
                    "at": format_datetime(now),
                    "request": request.to_dict(),
                    "decision": record.to_dict(),
                }
                self._append_locked(event)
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
        actor: str = "pentx",
    ) -> ApprovalRequest:
        """Record use for audit. Never turns an approval into a refusal."""
        now = self.clock()
        with self._lock:
            with self._file_lock():
                requests = self._snapshot_locked(self._read_locked())
                request = requests.get(str(approval_id))
                if request is None:
                    raise ApprovalNotFound(f"approval not found: {approval_id}")
                if not request.matches(
                    action=action,
                    target=target,
                    mission_id=mission_id,
                    goal=goal,
                ):
                    raise ApprovalBindingError("approval does not match the action context")
                request.use_count += 1
                request.last_used_at = format_datetime(now)
                event = {
                    "type": "used",
                    "at": format_datetime(now),
                    "actor": str(actor or "pentx"),
                    "request": request.to_dict(),
                }
                self._append_locked(event)
        return ApprovalRequest.from_dict(request.to_dict())

    def verify_chain(self) -> List[str]:
        errors: List[str] = []
        prev_hash = ""
        with self._lock:
            with self._file_lock():
                text = self.path.read_text(errors="replace") if self.path.exists() else ""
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
            expected = self._record_hash(event, prev_hash)
            actual = str(event.get("record_hash", ""))
            if actual != expected:
                errors.append(f"record {index} hash mismatch")
            if str(event.get("prev_hash", "")) != prev_hash:
                errors.append(f"record {index} prev_hash mismatch")
            prev_hash = actual
        return errors


class ApprovalChannel(ABC):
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

    def request(self, request: ApprovalRequest) -> ApprovalRequest:
        existing = self.ledger.find_matching(
            action=request.action,
            target=request.target,
            mission_id=request.mission_id or None,
            goal=request.goal or None,
            kind=request.kind or None,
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
