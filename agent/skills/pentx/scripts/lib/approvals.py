#!/usr/bin/env python3
"""Hash-chained human approval ledger for pentx.

The ledger coordinates the operator UI/API and the running mission.  It is
authoritative for authorization: expiry, use limits, revocation, binding and
hash-chain integrity are checked before an approval can authorize anything.
Corruption or incoherence fails closed with an explicit integrity error.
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
SCHEMA_VERSION = 1
LEDGER_SCHEMA_VERSION = SCHEMA_VERSION
INTEGRITY_ERROR = "Integrity-Error"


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
        max_uses: int = 1,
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
            requested_at=format_datetime(observed),
            expires_at=format_datetime(expiry),
            max_uses=max(0, int(max_uses)),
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
            "requested_at": self.requested_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "max_uses": self.max_uses,
            "use_count": self.use_count,
            "last_used_at": self.last_used_at,
            "reason": self.reason,
            "decision_id": self.decision_id,
            "revoked_at": self.revoked_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ApprovalRequest":
        raw_max = raw.get("max_uses", 1)
        if raw_max is None or raw_max == "":
            max_uses = 1
        else:
            max_uses = max(0, int(raw_max))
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
            mandate_id=str(raw.get("mandate_id", "")),
            action_fingerprint=str(raw.get("action_fingerprint", "")),
            requested_by=str(raw.get("requested_by", "pentx")),
            requested_at=str(raw.get("requested_at", "")),
            expires_at=str(raw.get("expires_at", "")),
            status=str(raw.get("status", ApprovalStatus.PENDING.value)),
            max_uses=max_uses,
            use_count=max(0, int(raw.get("use_count", 0) or 0)),
            last_used_at=str(raw.get("last_used_at", "")),
            reason=str(raw.get("reason", "")),
            decision_id=str(raw.get("decision_id", "")),
            revoked_at=str(raw.get("revoked_at", "")),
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

    def _record_hash(self, event: Dict[str, Any], prev_hash: str) -> str:
        core = {key: value for key, value in event.items() if key != "record_hash"}
        payload = prev_hash + self._canonical(core)
        return hashlib.sha256(payload.encode()).hexdigest()

    @staticmethod
    def _request_errors(request: ApprovalRequest, index: int) -> List[str]:
        errors: List[str] = []
        if not request.approval_id:
            errors.append(f"record {index} has no approval id")
        if not request.action:
            errors.append(f"record {index} has no action")
        if not request.target:
            errors.append(f"record {index} has no target")
        if request.status not in {item.value for item in ApprovalStatus}:
            errors.append(f"record {index} has invalid approval status")
        if request.max_uses < 0 or request.use_count < 0:
            errors.append(f"record {index} has negative use counters")
        if request.max_uses > 0 and request.use_count > request.max_uses:
            errors.append(f"record {index} exceeds its use limit")
        if parse_datetime(request.requested_at) is None:
            errors.append(f"record {index} has invalid requested_at")
        if parse_datetime(request.expires_at) is None:
            errors.append(f"record {index} has invalid expires_at")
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
        return errors

    def _inspect_text(
        self,
        text: str,
    ) -> tuple[List[Dict[str, Any]], List[str], Dict[str, ApprovalRequest]]:
        events: List[Dict[str, Any]] = []
        errors: List[str] = []
        requests: Dict[str, ApprovalRequest] = {}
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
            expected = self._record_hash(event, prev_hash)
            actual = str(event.get("record_hash", ""))
            if actual != expected:
                errors.append(f"record {index} hash mismatch")
            if str(event.get("prev_hash", "")) != prev_hash:
                errors.append(f"record {index} prev_hash mismatch")
            if event.get("schema_version") != SCHEMA_VERSION:
                errors.append(
                    f"record {index} unsupported schema version: "
                    f"{event.get('schema_version')!r}"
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
            try:
                request = ApprovalRequest.from_dict(raw_request)
            except Exception as exc:
                errors.append(f"record {index} has invalid request: {exc}")
                prev_hash = actual
                continue
            errors.extend(self._request_errors(request, index))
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
                    "requested_at",
                    "max_uses",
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
        return self._inspect_text(text)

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
        prev_hash = str(events[-1].get("record_hash", "")) if events else ""
        event = dict(event)
        event["schema_version"] = SCHEMA_VERSION
        event["prev_hash"] = prev_hash
        event["record_hash"] = self._record_hash(event, prev_hash)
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
