#!/usr/bin/env python3
"""Append-only decision traces for mission replay benchmarks."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from storage_retention import (
    OpsLogIntegrityError,
    StorageRetentionConfig,
    append_ops_log_line,
    list_ops_archives,
    read_ops_log_lines,
    read_ops_log_segments,
    resolve_storage_retention_config,
)


TRACE_VERSION = 1
TRACE_FILENAME = "trace.jsonl"
DECISION_EVENT = "decision"
RESULT_EVENT = "result"
HEADER_EVENT = "header"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def resolve_trace_path(path: Any) -> Path:
    candidate = Path(path)
    if candidate.is_dir():
        for child in (
            candidate / "mission" / TRACE_FILENAME,
            candidate / TRACE_FILENAME,
        ):
            if child.exists():
                return child
        return candidate / "mission" / TRACE_FILENAME
    return candidate


def _compact_finding(finding: Any) -> Dict[str, Any]:
    if not isinstance(finding, dict):
        return {}
    return {
        "key": str(finding.get("key", "")),
        "status": str(finding.get("status", "")),
        "severity": str(finding.get("severity", "")),
        "category": str(finding.get("category", "")),
        "name": str(finding.get("name", "")),
        "capability": str(finding.get("capability", "")),
        "port": int(finding.get("port", 0) or 0),
    }


class MissionTrace:
    """Writes replayable OODA decisions and execution results as JSON lines."""

    def __init__(
        self,
        path: Any,
        *,
        target: str,
        goal: str,
        mission_id: str = "",
        session_id: str = "",
        skill_packs: Optional[Iterable[Any]] = None,
        actions: Optional[Iterable[Any]] = None,
        retention_config: Optional[StorageRetentionConfig] = None,
        retention_path: Any = None,
        actor: str = "ops",
    ):
        self.path = Path(path)
        if retention_config is None:
            retention_config = resolve_storage_retention_config()
        if not isinstance(retention_config, StorageRetentionConfig):
            raise ValueError("retention_config must be a StorageRetentionConfig")
        self.retention_config = retention_config
        self.retention_path = Path(retention_path) if retention_path is not None else None
        self.mission_id = str(mission_id or "")
        self.actor = str(actor or "ops")
        self.header = {
            "version": TRACE_VERSION,
            "event": HEADER_EVENT,
            "recorded_at": utc_now(),
            "target": str(target or ""),
            "goal": str(goal or ""),
            "mission_id": str(mission_id or ""),
            "session_id": str(session_id or ""),
            "skill_packs": [str(item) for item in (skill_packs or [])],
            "actions": [str(item) for item in (actions or [])],
        }
        self._ensure_header()

    def _ensure_header(self) -> None:
        has_records = (
            (self.path.exists() and self.path.stat().st_size > 0)
            or bool(list_ops_archives(self.path))
        )
        if has_records:
            existing = _read_header(
                self.path, retention_path=self.retention_path
            )
            old_id = str((existing or {}).get("mission_id", ""))
            new_id = str(self.header.get("mission_id", ""))
            if old_id and new_id and old_id != new_id:
                raise ValueError(
                    f"trace {self.path} belongs to mission {old_id}, not {new_id}"
                )
            return
        self._append(self.header)

    def _append(self, payload: Dict[str, Any]) -> None:
        line = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        append_ops_log_line(
            self.path,
            line + "\n",
            config=self.retention_config,
            retention_path=self.retention_path,
            mission_id=self.mission_id,
            log_name="trace",
            actor=self.actor,
        )

    def decision(
        self,
        *,
        iteration: int,
        state: Any,
        findings: Iterable[Any],
        action: Any,
        plan: Any = None,
    ) -> None:
        payload = {
            "version": TRACE_VERSION,
            "event": DECISION_EVENT,
            "recorded_at": utc_now(),
            "iteration": max(1, int(iteration)),
            "action_id": str(getattr(action, "action_id", "")),
            "action": {
                "action_id": str(getattr(action, "action_id", "")),
                "phase": int(getattr(action, "phase", 0) or 0),
                "risk_action": str(getattr(action, "risk_action", "")),
                "terminal": bool(getattr(action, "terminal", False)),
            },
            "state": {
                "completed_actions": [
                    str(item)
                    for item in (getattr(state, "completed_actions", []) or [])
                ],
                "safe_mode": bool(getattr(state, "safe_mode", False)),
                "no_exploit": bool(getattr(state, "no_exploit", False)),
                "human_authorization": getattr(state, "human_authorization", None),
                "human_authorizations": list(
                    getattr(state, "human_authorizations", []) or []
                ),
            },
            "findings": [
                row
                for row in (
                    _compact_finding(item) for item in (findings or [])
                )
                if row
            ],
            "profile": dict(getattr(state, "target_profile", {}) or {}),
            "coverage": dict(getattr(state, "coverage", {}) or {}),
        }
        if plan is not None:
            plan_payload = (
                plan.to_dict()
                if hasattr(plan, "to_dict")
                else dict(plan) if isinstance(plan, dict) else None
            )
            if plan_payload is not None:
                payload["plan"] = plan_payload
        self._append(payload)

    def result(self, *, iteration: int, result: Any, state: Any = None) -> None:
        payload = {
            "version": TRACE_VERSION,
            "event": RESULT_EVENT,
            "recorded_at": utc_now(),
            "iteration": max(1, int(iteration)),
            "action_id": str(getattr(result, "action_id", "")),
            "result": (
                result.to_dict()
                if hasattr(result, "to_dict")
                else dict(result or {})
            ),
        }
        if state is not None:
            payload["coverage"] = dict(getattr(state, "coverage", {}) or {})
            payload["profile"] = dict(getattr(state, "target_profile", {}) or {})
            payload["completed_actions"] = [
                str(item)
                for item in (getattr(state, "completed_actions", []) or [])
            ]
            payload["findings_count"] = int(
                getattr(state, "findings_count", 0) or 0
            )
        self._append(payload)


def _read_header(
    path: Path, *, retention_path: Any = None
) -> Optional[Dict[str, Any]]:
    try:
        lines = read_ops_log_lines(
            path, retention_path=retention_path, verify=True
        )
    except OpsLogIntegrityError:
        raise
    except OSError:
        return None
    for source, _line_number, line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and payload.get("event") == HEADER_EVENT:
            return payload
    return None


@dataclass
class TraceData:
    path: Path
    header: Dict[str, Any]
    decisions: List[Dict[str, Any]] = field(default_factory=list)
    results: Dict[int, Dict[str, Any]] = field(default_factory=dict)

    @property
    def target(self) -> str:
        return str(self.header.get("target", ""))

    @property
    def goal(self) -> str:
        return str(self.header.get("goal", ""))

    @property
    def skill_packs(self) -> List[str]:
        return [str(item) for item in (self.header.get("skill_packs", []) or [])]


def load_trace(path: Any, *, retention_path: Any = None) -> TraceData:
    trace_path = resolve_trace_path(path)
    segments = read_ops_log_segments(
        trace_path, retention_path=retention_path, verify=True
    )
    if not segments:
        raise FileNotFoundError(f"trace not found: {trace_path}")
    header: Optional[Dict[str, Any]] = None
    decisions: List[Dict[str, Any]] = []
    results: Dict[int, Dict[str, Any]] = {}
    rows = read_ops_log_lines(
        trace_path, retention_path=retention_path, verify=True
    )
    for source, line_number, line in rows:
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"invalid JSON in {source}:{line_number}: {exc.msg}"
            ) from exc
        if not isinstance(payload, dict):
            raise ValueError(
                f"invalid trace record in {source}:{line_number}"
            )
        version = int(payload.get("version", 0) or 0)
        if version and version != TRACE_VERSION:
            raise ValueError(
                f"unsupported trace version {version} in "
                f"{source}:{line_number}"
            )
        event = str(payload.get("event", ""))
        if event == HEADER_EVENT:
            if header is None:
                header = payload
        elif event == DECISION_EVENT:
            decisions.append(payload)
        elif event == RESULT_EVENT:
            try:
                iteration = int(payload.get("iteration", 0) or 0)
            except (TypeError, ValueError):
                iteration = 0
            if iteration > 0:
                results[iteration] = payload
    if header is None:
        raise ValueError(f"trace header missing: {trace_path}")
    decisions.sort(key=lambda item: int(item.get("iteration", 0) or 0))
    return TraceData(
        path=trace_path,
        header=header,
        decisions=decisions,
        results=results,
    )
