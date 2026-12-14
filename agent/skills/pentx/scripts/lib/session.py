#!/usr/bin/env python3
"""Durable mission sessions for pentx.

A session is the long-lived container that owns one mission workspace.  The
session manifest is intentionally human-readable so an operator can locate,
list and resume work without remembering an internal mission id.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse


SESSION_FILENAME = "session.json"
SESSION_VERSION = 1


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _host(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"//{text}"
    return (urlparse(text).hostname or "").strip(".").lower()


def _slug(value: Any, fallback: str = "session", limit: int = 36) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return (text or fallback)[:limit].strip("-") or fallback


@dataclass
class SessionRecord:
    session_id: str
    name: str
    target: str
    goal: str
    workspace: str
    status: str = "initialized"
    mission_id: str = ""
    mission_ids: List[str] = field(default_factory=list)
    findings_count: int = 0
    finding_keys: List[str] = field(default_factory=list)
    completed_actions: List[str] = field(default_factory=list)
    scope: List[str] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    last_active_at: str = field(default_factory=utc_now)

    @property
    def path(self) -> Path:
        return Path(self.workspace)

    @property
    def manifest_path(self) -> Path:
        return self.path / SESSION_FILENAME

    def touch(self) -> None:
        value = utc_now()
        self.updated_at = value
        self.last_active_at = value

    def summary_line(self) -> str:
        return (
            f"{self.session_id}  status={self.status:<18} "
            f"goal={self.goal:<11} findings={self.findings_count:<4} "
            f"updated={self.updated_at}  {self.workspace}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": SESSION_VERSION,
            "session_id": self.session_id,
            "name": self.name,
            "target": self.target,
            "goal": self.goal,
            "workspace": self.workspace,
            "status": self.status,
            "mission_id": self.mission_id,
            "mission_ids": list(self.mission_ids),
            "findings_count": int(self.findings_count),
            "finding_keys": list(self.finding_keys),
            "completed_actions": list(self.completed_actions),
            "scope": list(self.scope),
            "excluded": list(self.excluded),
            "ports": list(self.ports),
            "context": dict(self.context),
            "notes": list(self.notes),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "last_active_at": self.last_active_at,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "SessionRecord":
        return cls(
            session_id=str(raw["session_id"]),
            name=str(raw.get("name", "") or raw["session_id"]),
            target=str(raw.get("target", "")),
            goal=str(raw.get("goal", "RECON")),
            workspace=str(raw.get("workspace", "")),
            status=str(raw.get("status", "initialized")),
            mission_id=str(raw.get("mission_id", "")),
            mission_ids=[str(item) for item in raw.get("mission_ids", [])],
            findings_count=int(raw.get("findings_count", 0) or 0),
            finding_keys=[str(item) for item in raw.get("finding_keys", [])],
            completed_actions=[str(item) for item in raw.get("completed_actions", [])],
            scope=[str(item) for item in raw.get("scope", [])],
            excluded=[str(item) for item in raw.get("excluded", [])],
            ports=[int(item) for item in raw.get("ports", []) if str(item).isdigit()],
            context=dict(raw.get("context", {})),
            notes=[str(item) for item in raw.get("notes", [])],
            created_at=str(raw.get("created_at", utc_now())),
            updated_at=str(raw.get("updated_at", utc_now())),
            last_active_at=str(raw.get("last_active_at", raw.get("updated_at", utc_now()))),
        )


class SessionStore:
    """Create, list, resolve and update session manifests."""

    def __init__(self, root: Any = "output/sessions"):
        self.root = Path(root)

    def new_id(self, target: Any = "", name: Any = "") -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        label = _slug(name or _host(target) or target)
        return f"{stamp}-{label}-{uuid.uuid4().hex[:6]}"

    def path_for(self, session_id: str) -> Path:
        return self.root / session_id

    def load(self, path: Any) -> SessionRecord:
        target = Path(path)
        if target.is_dir():
            target = target / SESSION_FILENAME
        raw = json.loads(target.read_text())
        record = SessionRecord.from_dict(raw)
        if not record.workspace:
            record.workspace = str(target.parent)
        return record

    def save(self, record: SessionRecord) -> Path:
        record.touch()
        path = record.manifest_path
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(record.to_dict(), indent=2, sort_keys=True, default=str)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(payload)
        os.replace(tmp, path)
        return path

    def create(
        self,
        target: Any,
        goal: Any = "RECON",
        *,
        workspace: Any = None,
        session_id: Optional[str] = None,
        name: Optional[str] = None,
        resume: bool = True,
    ) -> SessionRecord:
        workspace_path = Path(workspace) if workspace is not None else None
        if workspace_path is not None and resume:
            manifest = workspace_path / SESSION_FILENAME
            if manifest.exists():
                record = self.load(manifest)
                record.workspace = str(workspace_path)
                record.target = str(target)
                record.goal = str(goal or "RECON").upper()
                self.save(record)
                return record
        resolved_id = str(session_id or "").strip() or self.new_id(target, name)
        if workspace_path is None:
            workspace_path = self.path_for(resolved_id)
        workspace_path.mkdir(parents=True, exist_ok=True)
        record = SessionRecord(
            session_id=resolved_id,
            name=str(name or resolved_id),
            target=str(target),
            goal=str(goal or "RECON").upper(),
            workspace=str(workspace_path),
        )
        self.save(record)
        return record

    def update_from_state(self, record: SessionRecord, state: Any) -> SessionRecord:
        mission_id = str(getattr(state, "mission_id", "") or "")
        if mission_id and mission_id not in record.mission_ids:
            record.mission_ids.append(mission_id)
        if mission_id:
            record.mission_id = mission_id
        record.target = str(getattr(state, "target", record.target) or record.target)
        record.goal = str(getattr(state, "goal", record.goal) or record.goal)
        record.status = str(getattr(state, "status", record.status) or record.status)
        record.findings_count = int(getattr(state, "findings_count", 0) or 0)
        record.finding_keys = list(getattr(state, "finding_keys", []) or [])
        record.completed_actions = list(getattr(state, "completed_actions", []) or [])
        scope_context = getattr(state, "scope_context", {}) or {}
        record.scope = list(scope_context.get("scope", []) or record.scope)
        record.excluded = list(scope_context.get("excluded", []) or record.excluded)
        record.ports = list(scope_context.get("ports", []) or record.ports)
        record.context = {
            "stop_reason": str(getattr(state, "stop_reason", "") or ""),
            "pending_action": str(getattr(state, "pending_action", "") or ""),
            "pending_approval_id": str(getattr(state, "pending_approval_id", "") or ""),
            "human_authorized": bool(getattr(state, "human_authorization", None)),
            "execution_path": str(
                Path(record.workspace) / "mission" / "execution.json"
            ),
            "state_path": str(Path(record.workspace) / "mission" / "state.json"),
            "findings_dir": str(Path(record.workspace)),
            "last_iteration": int(getattr(state, "iteration", 0) or 0),
        }
        self.save(record)
        return record

    def register(self, record: SessionRecord) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        manifest = self.root / record.session_id / SESSION_FILENAME
        if manifest.resolve() == record.manifest_path.resolve():
            return
        manifest.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(record.to_dict(), indent=2, sort_keys=True, default=str)
        tmp = manifest.with_name(manifest.name + ".tmp")
        tmp.write_text(payload)
        os.replace(tmp, manifest)

    def list(self, *, root: Any = None) -> List[SessionRecord]:
        base = Path(root) if root is not None else self.root
        if not base.exists():
            return []
        rows: List[SessionRecord] = []
        for manifest in sorted(base.glob(f"*/{SESSION_FILENAME}")):
            try:
                rows.append(self.load(manifest))
            except Exception:
                continue
        rows.sort(key=lambda item: item.updated_at, reverse=True)
        return rows

    def latest(self, *, root: Any = None) -> Optional[SessionRecord]:
        rows = self.list(root=root)
        return rows[0] if rows else None

    def resolve(self, identifier: Any, *, root: Any = None) -> Optional[SessionRecord]:
        text = str(identifier or "").strip()
        if not text:
            return None
        if text.lower() in ("last", "latest", "@last"):
            return self.latest(root=root)
        candidate = Path(text)
        if candidate.exists():
            try:
                return self.load(candidate)
            except Exception:
                return None
        base = Path(root) if root is not None else self.root
        direct = base / text / SESSION_FILENAME
        if direct.exists():
            return self.load(direct)
        matches = [
            row
            for row in self.list(root=base)
            if row.session_id == text or row.session_id.startswith(text)
        ]
        if len(matches) == 1:
            return matches[0]
        return None


def format_sessions(rows: Iterable[SessionRecord]) -> str:
    values = list(rows)
    if not values:
        return "No sessions."
    return "\n".join(row.summary_line() for row in values)
