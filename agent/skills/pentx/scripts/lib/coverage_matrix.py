#!/usr/bin/env python3
"""Coverage matrix for deterministic, evidence-aware mission planning."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from technique_card import TechniqueCard


MATRIX_VERSION = 1


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class CoverageStatus(str, Enum):
    UNCOVERED = "uncovered"
    IN_PROGRESS = "in_progress"
    COVERED = "covered"
    BLOCKED = "blocked"
    NOT_APPLICABLE = "not_applicable"


ACTIVE_STATUSES = frozenset(
    {
        CoverageStatus.UNCOVERED.value,
        CoverageStatus.IN_PROGRESS.value,
        CoverageStatus.BLOCKED.value,
    }
)

_ACTION_STATUS = {
    "completed": CoverageStatus.COVERED.value,
    "adapted": CoverageStatus.COVERED.value,
    "resisted": CoverageStatus.BLOCKED.value,
    "blocked": CoverageStatus.BLOCKED.value,
    "awaiting_approval": CoverageStatus.BLOCKED.value,
    "halted": CoverageStatus.BLOCKED.value,
    "compensation-failed": CoverageStatus.BLOCKED.value,
    "compensation_failed": CoverageStatus.BLOCKED.value,
    "error": CoverageStatus.BLOCKED.value,
    "skipped": CoverageStatus.NOT_APPLICABLE.value,
}


def _status(value: Any) -> str:
    if isinstance(value, CoverageStatus):
        return value.value
    text = str(value or "").strip().lower()
    if text in {item.value for item in CoverageStatus}:
        return text
    return CoverageStatus.UNCOVERED.value


@dataclass
class CoverageEntry:
    technique_id: str
    domain: str
    action_id: str
    status: str = CoverageStatus.UNCOVERED.value
    attempts: int = 0
    finding_keys: List[str] = field(default_factory=list)
    reason: str = ""
    updated_at: str = field(default_factory=utc_now)

    @property
    def active(self) -> bool:
        return self.status in ACTIVE_STATUSES

    @property
    def covered(self) -> bool:
        return self.status == CoverageStatus.COVERED.value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "domain": self.domain,
            "action_id": self.action_id,
            "status": self.status,
            "attempts": int(self.attempts),
            "finding_keys": list(self.finding_keys),
            "reason": self.reason,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "CoverageEntry":
        return cls(
            technique_id=str(raw.get("technique_id", "")),
            domain=str(raw.get("domain", "custom")),
            action_id=str(raw.get("action_id", "")),
            status=_status(raw.get("status")),
            attempts=int(raw.get("attempts", 0) or 0),
            finding_keys=[str(item) for item in raw.get("finding_keys", [])],
            reason=str(raw.get("reason", "")),
            updated_at=str(raw.get("updated_at", utc_now())),
        )


@dataclass
class CoverageMatrix:
    entries: Dict[str, CoverageEntry] = field(default_factory=dict)
    version: int = MATRIX_VERSION

    @classmethod
    def from_cards(
        cls,
        cards: Iterable[TechniqueCard],
        profile: Any = None,
    ) -> "CoverageMatrix":
        matrix = cls()
        matrix.ensure_cards(cards, profile)
        return matrix

    def ensure_cards(
        self,
        cards: Iterable[TechniqueCard],
        profile: Any = None,
    ) -> "CoverageMatrix":
        for card in cards:
            entry = self.entries.get(card.technique_id)
            applicable = card.applicable(profile)
            reason = ""
            status = CoverageStatus.UNCOVERED.value
            if not card.executable:
                status = CoverageStatus.NOT_APPLICABLE.value
                reason = "technique is not executable in this runtime"
            elif not applicable:
                status = CoverageStatus.NOT_APPLICABLE.value
                reason = "not applicable to target profile"
            if entry is None:
                self.entries[card.technique_id] = CoverageEntry(
                    technique_id=card.technique_id,
                    domain=card.domain,
                    action_id=card.action_id,
                    status=status,
                    reason=reason,
                )
            elif (
                entry.status == CoverageStatus.NOT_APPLICABLE.value
                and applicable
                and card.executable
                and entry.reason == "not applicable to target profile"
            ):
                entry.status = CoverageStatus.UNCOVERED.value
                entry.reason = ""
                entry.updated_at = utc_now()
        return self

    def _mark(
        self,
        entry: CoverageEntry,
        status: Any,
        *,
        reason: str = "",
        finding_keys: Optional[Sequence[str]] = None,
        attempts: Optional[int] = None,
    ) -> CoverageEntry:
        entry.status = _status(status)
        entry.reason = str(reason or "")
        if finding_keys is not None:
            entry.finding_keys = sorted(
                {str(item) for item in finding_keys if str(item)}
            )
        if attempts is not None:
            entry.attempts = max(0, int(attempts))
        entry.updated_at = utc_now()
        return entry

    def mark(
        self,
        technique_id: str,
        status: Any,
        *,
        reason: str = "",
        finding_keys: Optional[Sequence[str]] = None,
        attempts: Optional[int] = None,
    ) -> Optional[CoverageEntry]:
        entry = self.entries.get(str(technique_id))
        if entry is None:
            return None
        return self._mark(
            entry,
            status,
            reason=reason,
            finding_keys=finding_keys,
            attempts=attempts,
        )

    def mark_action(
        self,
        action_id: str,
        status: Any,
        *,
        reason: str = "",
        finding_keys: Optional[Sequence[str]] = None,
        attempts: Optional[int] = None,
    ) -> List[CoverageEntry]:
        requested = _status(status)
        updated = []
        for entry in self.entries.values():
            if entry.action_id != str(action_id):
                continue
            if (
                entry.status == CoverageStatus.NOT_APPLICABLE.value
                and requested != CoverageStatus.NOT_APPLICABLE.value
            ):
                continue
            updated.append(
                self._mark(
                    entry,
                    status,
                    reason=reason,
                    finding_keys=finding_keys,
                    attempts=attempts,
                )
            )
        return updated

    def sync_state(
        self,
        state: Any,
        cards: Optional[Iterable[TechniqueCard]] = None,
        profile: Any = None,
    ) -> "CoverageMatrix":
        if cards is not None:
            self.ensure_cards(cards, profile)
        history = list(getattr(state, "action_history", []) or [])
        attempts: Dict[str, int] = {}
        latest: Dict[str, Dict[str, Any]] = {}
        for row in history:
            if not isinstance(row, dict):
                continue
            action_id = str(row.get("action_id", "")).strip()
            if not action_id:
                continue
            attempts[action_id] = attempts.get(action_id, 0) + max(
                1, int(row.get("attempts", 1) or 1)
            )
            latest[action_id] = row
        for action_id, row in latest.items():
            row_status = str(row.get("status", "")).strip().lower()
            mapped = _ACTION_STATUS.get(row_status, CoverageStatus.IN_PROGRESS.value)
            reason = str(row.get("error") or row.get("reason") or "")
            self.mark_action(
                action_id,
                mapped,
                reason=reason or f"action {row_status or 'observed'}",
                attempts=attempts.get(action_id, 0),
            )
        seen = set(latest)
        for action_id in list(getattr(state, "completed_actions", []) or []):
            action_id = str(action_id)
            if action_id in seen:
                continue
            self.mark_action(
                action_id,
                CoverageStatus.COVERED.value,
                reason="action completed",
            )
        return self

    def entry_for_technique(self, technique_id: str) -> Optional[CoverageEntry]:
        return self.entries.get(str(technique_id))

    def entry_for_action(self, action_id: str) -> Optional[CoverageEntry]:
        for entry in self.entries.values():
            if entry.action_id == str(action_id):
                return entry
        return None

    def status_for_technique(self, technique_id: str) -> str:
        entry = self.entry_for_technique(technique_id)
        return entry.status if entry is not None else CoverageStatus.UNCOVERED.value

    def status_for_action(self, action_id: str) -> str:
        entry = self.entry_for_action(action_id)
        return entry.status if entry is not None else CoverageStatus.UNCOVERED.value

    def available(self, card: TechniqueCard) -> bool:
        entry = self.entry_for_technique(card.technique_id)
        if entry is None:
            return True
        return entry.status in ACTIVE_STATUSES

    def pending_cards(self, cards: Iterable[TechniqueCard]) -> List[TechniqueCard]:
        return [card for card in cards if self.available(card)]

    def covered_actions(self) -> List[str]:
        return sorted(
            entry.action_id
            for entry in self.entries.values()
            if entry.status == CoverageStatus.COVERED.value and entry.action_id
        )

    def counts(self) -> Dict[str, int]:
        counts = {status.value: 0 for status in CoverageStatus}
        for entry in self.entries.values():
            counts[entry.status] = counts.get(entry.status, 0) + 1
        return counts

    def percent(self) -> float:
        counts = self.counts()
        applicable = len(self.entries) - counts[CoverageStatus.NOT_APPLICABLE.value]
        if applicable <= 0:
            return 100.0
        return round(counts[CoverageStatus.COVERED.value] * 100.0 / applicable, 1)

    def packs(self) -> Dict[str, Dict[str, Any]]:
        grouped: Dict[str, List[CoverageEntry]] = {}
        for entry in self.entries.values():
            grouped.setdefault(entry.domain, []).append(entry)
        packs = {}
        for domain, rows in sorted(grouped.items()):
            counts = {status.value: 0 for status in CoverageStatus}
            for entry in rows:
                counts[entry.status] = counts.get(entry.status, 0) + 1
            applicable = len(rows) - counts[CoverageStatus.NOT_APPLICABLE.value]
            packs[domain] = {
                "total": len(rows),
                "covered": counts[CoverageStatus.COVERED.value],
                "pending": counts[CoverageStatus.UNCOVERED.value]
                + counts[CoverageStatus.IN_PROGRESS.value]
                + counts[CoverageStatus.BLOCKED.value],
                "blocked": counts[CoverageStatus.BLOCKED.value],
                "not_applicable": counts[CoverageStatus.NOT_APPLICABLE.value],
                "percent": round(
                    counts[CoverageStatus.COVERED.value] * 100.0 / applicable, 1
                )
                if applicable > 0
                else 100.0,
            }
        return packs

    def summary(self) -> Dict[str, Any]:
        return {
            "version": int(self.version),
            "percent": self.percent(),
            "counts": self.counts(),
            "packs": self.packs(),
            "pending": sorted(
                entry.technique_id
                for entry in self.entries.values()
                if entry.active
            ),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": int(self.version),
            "entries": [
                self.entries[key].to_dict() for key in sorted(self.entries)
            ],
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "CoverageMatrix":
        matrix = cls(version=int(raw.get("version", MATRIX_VERSION) or MATRIX_VERSION))
        for item in raw.get("entries", []) or []:
            if not isinstance(item, dict):
                continue
            entry = CoverageEntry.from_dict(item)
            if entry.technique_id:
                matrix.entries[entry.technique_id] = entry
        return matrix

    def save(self, path: Any) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True, default=str)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(payload)
        os.replace(tmp, target)

    @classmethod
    def load(cls, path: Any) -> "CoverageMatrix":
        return cls.from_dict(json.loads(Path(path).read_text()))
