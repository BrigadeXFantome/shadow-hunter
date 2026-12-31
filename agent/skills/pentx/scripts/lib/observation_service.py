#!/usr/bin/env python3
"""Read-only mission observatory snapshots for the CLI and loopback console.

The service never writes to mission artifacts: it validates the mission state,
inspects the approval ledger, action journal, trace, findings, reports, and
gate audit without creating locks, temporary files, directories, or chmod
changes.  Confirmed findings require a valid replayable evidence artifact;
heuristic phase-4 outputs are always labelled and never counted as confirmed.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

import autonomy_mode
import findings_schema
import notifications
import report_gen
from action_journal import ActionJournal
from command_service import inspect_command_runtime_readonly
from approvals import ApprovalStatus, inspect_approval_ledger_readonly
from decision_rationale import DecisionRationale, DecisionRationaleError
from mission import MissionState
from mission_trace import load_trace
from storage_retention import (
    OpsLogIntegrityError,
    list_ops_archives,
    read_ops_log_lines,
)
from module_bindings import (
    DEFAULT_BINDING_PLAN,
    inspect_module_bindings_readonly,
)
from module_registry import (
    ModuleRegistryError,
    load_module_registry,
    project_module_registry,
)


OBSERVATION_SCHEMA_VERSION = "1.3"
DEFAULT_LABEL = "non renseigné"

REPORT_FILES: Tuple[Tuple[str, str, str], ...] = (
    ("exec-summary.html", "Résumé exécutif (HTML)", "html"),
    ("exec-summary.md", "Résumé exécutif (Markdown)", "markdown"),
    ("report.html", "Rapport complet (HTML)", "html"),
    ("report.md", "Rapport complet (Markdown)", "markdown"),
    ("findings.csv", "Findings (CSV)", "csv"),
    ("findings.sarif", "Findings (SARIF)", "sarif"),
    ("findings-merged.json", "Findings (JSON)", "json"),
)
REPORT_ALLOWLIST = tuple(name for name, _, _ in REPORT_FILES)

HEURISTIC_FILES: Tuple[Tuple[str, str], ...] = (
    ("post-exploit.json", "post_exploit"),
    ("lateral-movement.json", "lateral_movement"),
    ("data-exfil.json", "data_exfil"),
    ("persistence.json", "persistence"),
    ("token-theft.json", "token_theft"),
    ("credential-dumping.json", "credential_dumping"),
)

_ACTIVE_STATES = frozenset({"active", "closed", "ok"})
_CONTEXTUAL_STATES = frozenset(
    {"open", "half_open", "suspended", "awaiting_approval", "pending", "cooling_down"}
)
_RISK_STATES = frozenset(
    {"stopped", "integrity_error", "halted", "error", "failed", "compensation_failed"}
)


class ObservationError(ValueError):
    """Raised when the mission state cannot be observed safely."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def resolve_mission_layout(path: Any) -> Tuple[Path, Path]:
    """Resolve an output root, mission directory, or state file path."""
    candidate = Path(path).expanduser()
    if candidate.is_file():
        if candidate.name == "state.json":
            return candidate.parent, candidate.parent.parent
        return candidate, candidate.parent
    if (candidate / "mission" / "state.json").exists() or (
        (candidate / "mission").is_dir() and not (candidate / "state.json").exists()
    ):
        return candidate / "mission", candidate
    return candidate, candidate.parent


def _clean_text(
    value: Any,
    *,
    limit: int = 512,
    default: Optional[str] = None,
) -> Optional[str]:
    if value is None:
        return default
    try:
        text = findings_schema.redact_text(str(value))
    except Exception:
        text = findings_schema.REDACTED
    if len(text) > limit:
        text = text[: max(0, limit - 1)] + "…"
    return text


def _clean_list(
    value: Any,
    *,
    limit: int = 20,
    item_limit: int = 200,
) -> List[str]:
    if isinstance(value, (set, tuple, list)):
        iterable: Iterable[Any] = value
    elif isinstance(value, str):
        iterable = [value]
    else:
        return []
    rows: List[str] = []
    for item in iterable:
        cleaned = _clean_text(item, limit=item_limit)
        if cleaned is not None:
            rows.append(cleaned)
        if len(rows) >= limit:
            break
    return rows


def _clean_mapping(
    value: Any,
    *,
    max_bytes: int = 8192,
) -> Optional[Dict[str, Any]]:
    if not isinstance(value, Mapping):
        return None
    try:
        redacted = findings_schema.redact_data(dict(value))
        encoded = json.dumps(redacted, sort_keys=True, default=str, allow_nan=False)
    except Exception:
        return None
    if len(encoded.encode("utf-8")) > max_bytes:
        return None
    return redacted if isinstance(redacted, dict) else None


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    parsed = float(value)
    return parsed if math.isfinite(parsed) else None


def _integer(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def _boolean(value: Any) -> Optional[bool]:
    return bool(value) if isinstance(value, bool) else None


def _tone(state: Optional[str]) -> str:
    normalized = str(state or "").strip().lower()
    if normalized in _ACTIVE_STATES:
        return "active"
    if normalized in _CONTEXTUAL_STATES:
        return "contextual"
    if normalized in _RISK_STATES:
        return "risk"
    return "neutral"


def _normalize_mode(value: Any) -> Optional[str]:
    return autonomy_mode.normalize_mode(value, allow_legacy=True)


def _add_issue(
    issues: List[Dict[str, str]],
    source: str,
    severity: str,
    message: Any,
) -> None:
    cleaned = _clean_text(message, limit=500, default="") or ""
    entry = {"source": str(source), "severity": str(severity), "message": cleaned}
    if entry not in issues:
        issues.append(entry)


def _read_state(
    mission_dir: Path,
) -> Tuple[Dict[str, Any], MissionState]:
    state_path = mission_dir / "state.json"
    try:
        text = state_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ObservationError(f"mission state not found: {state_path}") from exc
    except OSError as exc:
        raise ObservationError(f"mission state unreadable: {state_path}") from exc
    try:
        raw = json.loads(text)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ObservationError("mission state is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ObservationError("mission state must be a JSON object")
    for key in ("mission_id", "target"):
        if not isinstance(raw.get(key), str) or not raw.get(key, "").strip():
            raise ObservationError(f"mission state is missing {key}")
    if "metadata" in raw and not isinstance(raw["metadata"], dict):
        raise ObservationError("mission state metadata must be an object")
    try:
        state = MissionState.from_dict(raw)
    except Exception as exc:
        raise ObservationError(f"mission state is invalid: {exc}") from exc
    return raw, state


def _scan_gate_audit(
    path: Path,
    issues: List[Dict[str, str]],
) -> Optional[Dict[str, Any]]:
    latest_decision: Optional[Dict[str, Any]] = None
    try:
        if not path.exists() and not list_ops_archives(path):
            return None
        rows = read_ops_log_lines(path)
    except OpsLogIntegrityError as exc:
        _add_issue(
            issues,
            "gate-audit",
            "error",
            f"gate audit integrity error: {exc}",
        )
        return None
    malformed = 0
    invalid_objects = 0
    for _source, _line_number, line in rows:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(payload, dict):
            invalid_objects += 1
            continue
        if isinstance(payload.get("budget"), Mapping) or isinstance(
            payload.get("circuit_breaker"), Mapping
        ):
            latest_decision = payload
    if malformed:
        _add_issue(
            issues,
            "gate-audit",
            "warning",
            f"gate audit contains {malformed} malformed JSON record(s)",
        )
    if invalid_objects:
        _add_issue(
            issues,
            "gate-audit",
            "warning",
            f"gate audit contains {invalid_objects} non-object record(s)",
        )
    return latest_decision


def _resolve_mode(
    metadata: Mapping[str, Any],
    mode_snapshot: Mapping[str, Any],
    state: Mapping[str, Any],
    issues: List[Dict[str, str]],
) -> Dict[str, Any]:
    if "mode" in metadata:
        _add_issue(
            issues,
            "state.mode",
            "warning",
            "state metadata.mode is ignored; the confirmed mode ledger is authoritative",
        )
    resolved = autonomy_mode.resolve_effective_for_observation(
        mode_snapshot,
        state=state,
    )
    if resolved.get("source") == "mode-ledger" and not resolved.get("downgraded"):
        resolved["note"] = (
            "confirmed transition from the mode ledger "
            f"(sequence {resolved.get('sequence', 0)})"
        )
    elif not resolved.get("note"):
        resolved["note"] = (
            "default; no confirmed mode transition"
            if not resolved.get("recorded")
            else "effective mode resolved from the confirmed mode ledger"
        )
    return resolved


def _project_raw_journal_plan(
    events: Iterable[Mapping[str, Any]],
    issues: List[Dict[str, str]],
) -> Optional[Dict[str, Any]]:
    for event in reversed(list(events)):
        if str(event.get("event_type", "")) != "decision":
            continue
        details = event.get("details")
        if not isinstance(details, Mapping):
            continue
        raw_rationale = details.get("decision_rationale")
        if raw_rationale is None:
            continue
        try:
            rationale = DecisionRationale.from_value(raw_rationale)
        except DecisionRationaleError as exc:
            _add_issue(
                issues,
                "action-journal",
                "warning",
                f"decision rationale invalid; omitted: {exc}",
            )
            continue
        rationale_payload = rationale.to_dict()
        payload = dict(rationale_payload)
        payload["decision_rationale"] = rationale_payload
        payload["action_id"] = str(
            event.get("action_id", rationale_payload.get("action_id", ""))
        )
        payload["target"] = str(
            event.get("target", rationale_payload.get("target", ""))
        )
        return payload
    return None


def _project_rationale(
    raw: Any,
    source: str,
    issues: List[Dict[str, str]],
) -> Optional[Dict[str, Any]]:
    if raw is None:
        return None
    try:
        rationale = DecisionRationale.from_value(raw)
    except DecisionRationaleError as exc:
        _add_issue(
            issues,
            source,
            "warning",
            f"decision rationale invalid; omitted: {exc}",
        )
        return None
    data = rationale.to_dict()
    return {
        "version": _clean_text(data.get("version"), limit=32),
        "action_id": _clean_text(data.get("action_id"), limit=256),
        "target": _clean_text(data.get("target"), limit=2048),
        "expected_cost": _number(data.get("expected_cost")),
        "expected_value": _number(data.get("expected_value")),
        "tier": _integer(data.get("tier")),
        "min_confidence": _number(data.get("min_confidence")),
        "rationale": _clean_text(data.get("rationale"), limit=4096),
        "degraded": _boolean(data.get("degraded")),
        "fallback_reason": _clean_text(data.get("fallback_reason"), limit=128),
        "graph_degraded": _boolean(data.get("graph_degraded")),
        "policy_version": _clean_text(data.get("policy_version"), limit=64),
        "graph_version": _clean_text(data.get("graph_version"), limit=64),
        "alternatives": _project_alternatives(data.get("alternatives")),
    }


def _project_alternatives(raw: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw, (list, tuple)):
        return []
    rows: List[Dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        reason = item.get("reason_rejected", item.get("reason"))
        row: Dict[str, Any] = {
            "action_id": _clean_text(item.get("action_id"), limit=256),
            "reason_rejected": _clean_text(reason, limit=64),
            "expected_cost": _number(item.get("expected_cost")),
            "expected_value": _number(item.get("expected_value")),
            "tier": _integer(item.get("tier")),
            "min_confidence": _number(item.get("min_confidence")),
        }
        reservation = _clean_mapping(item.get("reservation"), max_bytes=2048)
        if reservation is not None:
            row["reservation"] = reservation
        rows.append(row)
        if len(rows) >= 50:
            break
    return rows


def _project_plan(
    raw_plan: Mapping[str, Any],
    *,
    source: str,
    issues: List[Dict[str, str]],
) -> Dict[str, Any]:
    raw_action = raw_plan.get("action")
    action: Optional[Dict[str, Any]] = None
    if isinstance(raw_action, Mapping):
        action = {
            "action_id": _clean_text(
                raw_action.get("action_id", raw_plan.get("action_id")),
                limit=256,
            ),
            "phase": _integer(raw_action.get("phase")),
            "risk_action": _clean_text(raw_action.get("risk_action"), limit=128),
            "terminal": _boolean(raw_action.get("terminal")),
        }
    action_id = _clean_text(raw_plan.get("action_id"), limit=256)
    if action_id is None and action is not None:
        action_id = action.get("action_id")
    raw_rationale = raw_plan.get("decision_rationale")
    rationale = _project_rationale(raw_rationale, source, issues)
    alternatives = _project_alternatives(raw_plan.get("alternatives"))
    if not alternatives and rationale is not None:
        alternatives = list(rationale.get("alternatives", []))
    reservation = _clean_mapping(raw_plan.get("reservation"), max_bytes=8192)
    return {
        "recorded": True,
        "source": source,
        "status": "planned",
        "action_id": action_id,
        "action": action,
        "target": _clean_text(raw_plan.get("target"), limit=2048),
        "tier": _integer(raw_plan.get("tier")),
        "expected_cost": _number(raw_plan.get("expected_cost")),
        "expected_value": _number(raw_plan.get("expected_value")),
        "min_confidence": _number(raw_plan.get("min_confidence")),
        "reservation": reservation,
        "rationale": _clean_text(raw_plan.get("rationale"), limit=4096),
        "degraded": _boolean(raw_plan.get("degraded")),
        "fallback_reason": _clean_text(raw_plan.get("fallback_reason"), limit=128),
        "graph_degraded": _boolean(raw_plan.get("graph_degraded")),
        "policy_version": _clean_text(raw_plan.get("policy_version"), limit=64),
        "detection_score": _number(raw_plan.get("detection_score")),
        "disambiguation": _boolean(raw_plan.get("disambiguation")),
        "disambiguation_reason": _clean_text(
            raw_plan.get("disambiguation_reason"), limit=128
        ),
        "alternatives": alternatives,
        "decision_rationale": rationale,
    }


def _empty_plan() -> Dict[str, Any]:
    return {
        "recorded": False,
        "source": None,
        "status": "unknown",
        "action_id": None,
        "action": None,
        "target": None,
        "tier": None,
        "expected_cost": None,
        "expected_value": None,
        "min_confidence": None,
        "reservation": None,
        "rationale": None,
        "degraded": None,
        "fallback_reason": None,
        "graph_degraded": None,
        "policy_version": None,
        "detection_score": None,
        "disambiguation": None,
        "disambiguation_reason": None,
        "alternatives": [],
        "decision_rationale": None,
    }


def _build_plan(
    raw: Mapping[str, Any],
    trace_entry: Optional[Dict[str, Any]],
    journal_events: Iterable[Mapping[str, Any]],
    issues: List[Dict[str, str]],
) -> Dict[str, Any]:
    plan: Optional[Dict[str, Any]] = None
    if trace_entry is not None:
        raw_plan = trace_entry.get("plan")
        if isinstance(raw_plan, Mapping):
            plan = _project_plan(raw_plan, source="trace", issues=issues)
    if plan is None:
        journal_plan = _project_raw_journal_plan(journal_events, issues)
        if journal_plan is not None:
            plan = _project_plan(
                journal_plan,
                source="action_journal",
                issues=issues,
            )
    pending_approval_id = _clean_text(raw.get("pending_approval_id"), limit=256)
    pending_action = _clean_text(raw.get("pending_action"), limit=256)
    awaiting = bool(pending_approval_id or pending_action)
    if plan is None and awaiting:
        plan = _empty_plan()
        plan.update(
            {
                "recorded": True,
                "source": "state.pending",
                "action_id": pending_action,
                "target": _clean_text(raw.get("target"), limit=2048),
            }
        )
    if plan is None:
        plan = _empty_plan()
    if awaiting:
        plan["status"] = "awaiting_approval"
    elif plan.get("recorded"):
        plan["status"] = "planned"
    plan["pending_approval_id"] = pending_approval_id
    plan["pending_action"] = pending_action
    return plan


def _pick_number(
    order: Iterable[Tuple[str, Any]],
    keys: Iterable[str],
    *,
    integer: bool = False,
) -> Tuple[Optional[Any], Optional[str]]:
    for source, mapping in order:
        if not isinstance(mapping, Mapping):
            continue
        for key in keys:
            if key not in mapping:
                continue
            value = mapping.get(key)
            parsed = _integer(value) if integer else _number(value)
            if parsed is not None:
                return parsed, source
    return None, None


def _build_budget(
    raw: Mapping[str, Any],
    gate_decision: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    gate_decision = gate_decision or {}
    gate_budget = gate_decision.get("budget")
    gate_cb = gate_decision.get("circuit_breaker")
    cb = raw.get("circuit_breaker")
    suspension = raw.get("suspension")
    order = (
        ("gate-audit", gate_budget),
        ("state.circuit_breaker", cb),
        ("gate-audit", gate_cb),
        ("state.suspension", suspension),
    )
    used_sources: List[str] = []

    def pick(keys: Iterable[str], integer: bool = False) -> Optional[Any]:
        value, source = _pick_number(order, keys, integer=integer)
        if source is not None and source not in used_sources:
            used_sources.append(source)
        return value

    requests_remaining = pick(("requests_remaining", "budget_remaining"))
    requests_limit = pick(("requests_limit", "budget_limit"))
    requests_committed = pick(
        ("requests_committed", "budget_committed", "requests_used")
    )
    requests_reserved = pick(("requests_reserved",))
    requests_settled = pick(("requests_settled",))
    concurrency_limit = pick(("concurrency_limit",))
    concurrency_available = pick(("concurrency_available",))
    concurrency_reserved = pick(("concurrency_reserved",))
    destructive_remaining = pick(("destructive_remaining",))
    destructive_limit = pick(("destructive_limit",))
    destructive_reserved = pick(("destructive_reserved",))
    destructive_settled = pick(("destructive_settled",))
    ratio = pick(("budget_ratio", "ratio"))
    epoch = pick(("epoch",), integer=True)
    policy_version, _ = _pick_number_text(
        order,
        ("policy_version",),
    )
    mission_budget_seconds = _integer(raw.get("budget_seconds"))
    recorded = any(
        value is not None
        for value in (
            requests_remaining,
            requests_limit,
            requests_committed,
            requests_reserved,
            requests_settled,
            concurrency_limit,
            concurrency_available,
            destructive_remaining,
            destructive_limit,
            ratio,
        )
    )
    if "gate-audit" in used_sources:
        source = "gate-audit"
    elif "state.circuit_breaker" in used_sources:
        source = "state.circuit_breaker"
    elif "state.suspension" in used_sources:
        source = "state.suspension"
    else:
        source = None
    return {
        "recorded": recorded,
        "source": source,
        "requests_remaining": requests_remaining,
        "requests_limit": requests_limit,
        "requests_committed": requests_committed,
        "requests_reserved": requests_reserved,
        "requests_settled": requests_settled,
        "concurrency_limit": concurrency_limit,
        "concurrency_available": concurrency_available,
        "concurrency_reserved": concurrency_reserved,
        "destructive_remaining": destructive_remaining,
        "destructive_limit": destructive_limit,
        "destructive_reserved": destructive_reserved,
        "destructive_settled": destructive_settled,
        "budget_ratio": ratio,
        "epoch": epoch,
        "policy_version": policy_version,
        "mission_budget_seconds": mission_budget_seconds,
    }


def _pick_number_text(
    order: Iterable[Tuple[str, Any]],
    keys: Iterable[str],
) -> Tuple[Optional[str], Optional[str]]:
    for source, mapping in order:
        if not isinstance(mapping, Mapping):
            continue
        for key in keys:
            value = mapping.get(key)
            if value in (None, ""):
                continue
            cleaned = _clean_text(value, limit=128)
            if cleaned:
                return cleaned, source
    return None, None


def _build_detection(
    raw: Mapping[str, Any],
    gate_decision: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    gate_decision = gate_decision or {}
    gate_budget = gate_decision.get("budget")
    gate_cb = gate_decision.get("circuit_breaker")
    cb = raw.get("circuit_breaker")
    suspension = raw.get("suspension")
    order = (
        ("state.circuit_breaker", cb),
        ("gate-audit", gate_budget),
        ("gate-audit", gate_cb),
        ("state.suspension", suspension),
    )
    score, score_source = _pick_number(order, ("detection_score", "score"))
    ceiling, ceiling_source = _pick_number(
        order,
        ("detection_ceiling", "detection_score_max", "score_max"),
    )
    policy_version, policy_source = _pick_number_text(
        order,
        ("policy_version", "confidence_policy_version"),
    )
    sources = [
        item
        for item in (score_source, ceiling_source, policy_source)
        if item is not None
    ]
    if "state.circuit_breaker" in sources:
        source = "state.circuit_breaker"
    elif "gate-audit" in sources:
        source = "gate-audit"
    elif "state.suspension" in sources:
        source = "state.suspension"
    else:
        source = None
    return {
        "recorded": score is not None or ceiling is not None,
        "source": source,
        "score": score,
        "ceiling": ceiling,
        "policy_version": policy_version,
    }


def _build_circuit_breaker(raw: Mapping[str, Any]) -> Dict[str, Any]:
    cb = raw.get("circuit_breaker")
    suspension = raw.get("suspension")
    if isinstance(cb, Mapping) and cb:
        source = "state.circuit_breaker"
        data: Mapping[str, Any] = cb
    elif isinstance(suspension, Mapping) and suspension:
        source = "state.suspension"
        data = suspension
    else:
        source = None
        data = {}
    keys = (
        "state",
        "reason_code",
        "reason",
        "scope",
        "action_required",
        "suspended_at",
        "opened_at",
        "cooldown_until",
        "cooldown_remaining_seconds",
        "trip_count",
        "sustained_count",
        "probe_in_flight",
        "auto_pilot_continuing",
        "detection_score",
        "detection_ceiling",
        "budget_ratio",
        "budget_remaining",
        "budget_committed",
        "budget_limit",
        "transition_seq",
        "epoch",
        "policy_version",
    )
    numeric = {
        "cooldown_remaining_seconds",
        "detection_score",
        "detection_ceiling",
        "budget_ratio",
    }
    integer = {
        "trip_count",
        "sustained_count",
        "budget_remaining",
        "budget_committed",
        "budget_limit",
        "transition_seq",
        "epoch",
    }
    boolean = {"probe_in_flight", "auto_pilot_continuing"}
    result: Dict[str, Any] = {"recorded": source is not None, "source": source}
    for key in keys:
        if not isinstance(data, Mapping) or key not in data:
            result[key] = None
        elif key in numeric:
            result[key] = _number(data.get(key))
        elif key in integer:
            result[key] = _integer(data.get(key))
        elif key in boolean:
            result[key] = _boolean(data.get(key))
        else:
            result[key] = _clean_text(data.get(key), limit=512)
    breaker_state = str(data.get("state", "") or "")
    result["state"] = _clean_text(breaker_state, limit=64) if breaker_state else None
    result["tone"] = _tone(breaker_state)
    result["suspended"] = breaker_state in ("suspended", "stopped")
    return result


def _build_branches(
    raw: Mapping[str, Any],
    breaker: Mapping[str, Any],
) -> List[Dict[str, Any]]:
    raw_suspension = raw.get("suspension")
    raw_cb = raw.get("circuit_breaker")
    branch_keys = {"branch_id", "branch_state", "suspension", "circuit_breaker"}
    if not any(key in raw for key in branch_keys):
        return []
    branch_id = raw.get("branch_id")
    branch_state = raw.get("branch_state")
    if branch_id in (None, "") and isinstance(raw_cb, Mapping):
        branch_id = raw_cb.get("branch_id")
    if branch_id in (None, "") and isinstance(raw_suspension, Mapping):
        branch_id = raw_suspension.get("branch_id")
    if branch_state in (None, "") and isinstance(raw_suspension, Mapping):
        branch_state = raw_suspension.get("state")
    if branch_state in (None, "") and isinstance(raw_cb, Mapping):
        branch_state = raw_cb.get("state")
    if branch_id in (None, "") and branch_state in (None, ""):
        return []
    clean_state = _clean_text(branch_state, limit=64)
    tone = _tone(clean_state)
    if tone == "neutral" and breaker.get("recorded"):
        tone = breaker.get("tone", "neutral")
    return [
        {
            "branch_id": _clean_text(branch_id, limit=256),
            "state": clean_state,
            "tone": tone,
            "suspended": bool(
                clean_state in ("suspended", "stopped")
                or isinstance(raw_suspension, Mapping)
                and str(raw_suspension.get("state", "")) in ("suspended", "stopped")
            ),
        }
    ]


def _project_graph(
    metadata: Mapping[str, Any],
    issues: List[Dict[str, str]],
) -> Dict[str, Any]:
    raw_graph = metadata.get("graph")
    if raw_graph is not None and not isinstance(raw_graph, Mapping):
        _add_issue(
            issues,
            "state.graph",
            "warning",
            "state metadata.graph is not an object; ignored",
        )
        raw_graph = {}
    graph = raw_graph if isinstance(raw_graph, Mapping) else {}
    recorded = bool(graph)
    confidence_raw = graph.get("confidence")
    confidence: Optional[Dict[str, Any]] = None
    if isinstance(confidence_raw, Mapping):
        confidence = {
            "policy_version": _clean_text(
                confidence_raw.get("policy_version"), limit=64
            ),
            "policy_versions": _clean_list(
                confidence_raw.get("policy_versions"), limit=20, item_limit=64
            ),
            "stale_nodes": _integer(confidence_raw.get("stale_nodes")),
            "stale_edges": _integer(confidence_raw.get("stale_edges")),
            "conflict_nodes": _integer(confidence_raw.get("conflict_nodes")),
            "conflict_edges": _integer(confidence_raw.get("conflict_edges")),
            "node_count": _integer(confidence_raw.get("node_count")),
            "edge_count": _integer(confidence_raw.get("edge_count")),
            "min_confidence": _number(confidence_raw.get("min_confidence")),
            "max_confidence": _number(confidence_raw.get("max_confidence")),
        }
    snapshot_raw = graph.get("snapshot")
    snapshot: Optional[Dict[str, Any]] = None
    if isinstance(snapshot_raw, Mapping):
        snapshot = {
            "status": _clean_text(snapshot_raw.get("status"), limit=64),
            "load_status": _clean_text(snapshot_raw.get("load_status"), limit=64),
            "fallback": _boolean(snapshot_raw.get("fallback")),
            "loaded_version": _integer(snapshot_raw.get("loaded_version")),
            "written_version": _integer(snapshot_raw.get("written_version")),
            "written_at": _clean_text(snapshot_raw.get("written_at"), limit=64),
            "phase": _integer(snapshot_raw.get("phase")),
        }
    performance_raw = graph.get("performance")
    performance: Optional[Dict[str, Any]] = None
    if isinstance(performance_raw, Mapping):
        performance = {
            "mode": _clean_text(performance_raw.get("mode"), limit=32),
            "graph_load_ms": _number(performance_raw.get("graph_load_ms")),
            "last_plan_ms": _number(performance_raw.get("last_plan_ms")),
            "reasons": _clean_list(performance_raw.get("reasons"), limit=10, item_limit=80),
            "budget": _clean_mapping(performance_raw.get("budget"), max_bytes=2048),
            "cost_cache": _clean_mapping(
                performance_raw.get("cost_cache"), max_bytes=2048
            ),
        }
    export_raw = graph.get("export")
    export_status = (
        _clean_text(export_raw.get("status"), limit=64)
        if isinstance(export_raw, Mapping)
        else None
    )

    def count_list(key: str) -> Optional[int]:
        value = graph.get(key)
        if isinstance(value, (list, tuple, set)):
            return len(value)
        return None

    return {
        "recorded": recorded,
        "status": _clean_text(graph.get("status"), limit=64),
        "graph_version": _integer(graph.get("graph_version")),
        "nodes": _integer(graph.get("nodes")),
        "edges": _integer(graph.get("edges")),
        "evidence_nodes": _integer(graph.get("evidence_nodes")),
        "finding_nodes": _integer(graph.get("finding_nodes")),
        "event_count": _integer(graph.get("event_count")),
        "policy_version": _clean_text(graph.get("policy_version"), limit=64),
        "degraded": _boolean(graph.get("degraded")),
        "graph_degraded": _boolean(graph.get("graph_degraded")),
        "last_sync_at": _clean_text(graph.get("last_sync_at"), limit=64),
        "error": _clean_text(graph.get("error"), limit=300),
        "confidence": confidence,
        "snapshot": snapshot,
        "export_status": export_status,
        "performance": performance,
        "warnings_count": count_list("warnings"),
        "uncertainties_count": count_list("uncertainties"),
        "missing_correlations_count": count_list("missing_correlations"),
    }


def _phase_directories(out_dir: Path, issues: List[Dict[str, str]]) -> List[Path]:
    try:
        entries = sorted(out_dir.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        _add_issue(
            issues,
            "findings",
            "error",
            f"mission output directory unreadable: {exc}",
        )
        return []
    return [
        item
        for item in entries
        if item.name.startswith("phase") and item.is_dir() and not item.is_symlink()
    ]


def _load_findings(
    out_dir: Path,
    issues: List[Dict[str, str]],
) -> Dict[str, Any]:
    phase_dirs = _phase_directories(out_dir, issues)
    load_dirs: List[Path] = []
    raw_statuses: Dict[str, set[str]] = {}
    for phase_dir in phase_dirs:
        path = phase_dir / "findings.jsonl"
        if not path.exists():
            continue
        if path.is_symlink():
            _add_issue(
                issues,
                "findings",
                "warning",
                f"{phase_dir.name}/findings.jsonl is a symlink; skipped",
            )
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            _add_issue(
                issues,
                "findings",
                "error",
                f"{phase_dir.name}/findings.jsonl unreadable: {exc}",
            )
            continue
        load_dir_ok = False
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = json.loads(stripped)
            except json.JSONDecodeError:
                _add_issue(
                    issues,
                    "findings",
                    "error",
                    f"{phase_dir.name}/findings.jsonl line {line_number} is not valid JSON",
                )
                continue
            if not isinstance(raw, dict):
                _add_issue(
                    issues,
                    "findings",
                    "error",
                    f"{phase_dir.name}/findings.jsonl line {line_number} is not an object",
                )
                continue
            key = raw.get("key")
            if not isinstance(key, str) or not key:
                _add_issue(
                    issues,
                    "findings",
                    "error",
                    f"{phase_dir.name}/findings.jsonl line {line_number} has no key",
                )
                continue
            raw_statuses.setdefault(key, set()).add(str(raw.get("status", "")))
            load_dir_ok = True
        if load_dir_ok:
            load_dirs.append(phase_dir)
    if not load_dirs:
        return {
            "items": [],
            "total": 0,
            "confirmed": 0,
            "by_status": {},
            "by_severity": {},
        }
    try:
        merged = report_gen.load_all(load_dirs)
    except Exception as exc:
        _add_issue(
            issues,
            "findings",
            "error",
            f"findings could not be sanitized: {exc}",
        )
        return {
            "items": [],
            "total": 0,
            "confirmed": 0,
            "by_status": {},
            "by_severity": {},
        }
    items: List[Dict[str, Any]] = []
    by_status: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    confirmed_total = 0
    for finding in merged:
        if not isinstance(finding, dict):
            continue
        key = _clean_text(finding.get("key"), limit=512) or ""
        base_dir = finding.get("_pentx_base_dir")
        _, artifact = findings_schema.locate_evidence_artifact(finding)
        replayable = False
        artifact_summary: Optional[Dict[str, Any]] = None
        if isinstance(artifact, dict):
            artifact_summary = {
                "sha256": _clean_text(
                    artifact.get("artifact_sha256")
                    or artifact.get("sha256")
                    or artifact.get("hash"),
                    limit=128,
                ),
                "tool": _clean_text(artifact.get("tool"), limit=128),
                "tool_version": _clean_text(
                    artifact.get("tool_version"), limit=128
                ),
                "target": _clean_text(artifact.get("target"), limit=1024),
                "timestamp": _clean_text(artifact.get("timestamp"), limit=64),
                "mission_id": _clean_text(artifact.get("mission_id"), limit=128),
                "action_id": _clean_text(artifact.get("action_id"), limit=128),
            }
            try:
                artifact_errors = findings_schema.validate_evidence_artifact(
                    artifact,
                    dict(finding),
                    base_dir=base_dir,
                )
            except Exception:
                artifact_errors = ["artifact validation failed"]
            replayable = not artifact_errors
        status = _clean_text(finding.get("status"), limit=64) or "Unknown"
        note: Optional[str] = None
        if status == "Confirmed" and not replayable:
            status = "Suspected"
            note = "Confirmed downgraded: no replayable artifact"
        elif (
            status != "Confirmed"
            and "Confirmed" in raw_statuses.get(str(finding.get("key", "")), set())
        ):
            note = "Confirmed downgraded: no replayable artifact"
        if note == "Confirmed downgraded: no replayable artifact":
            _add_issue(
                issues,
                "findings",
                "warning",
                f"finding {key} Confirmed downgraded to {status}: "
                "no replayable artifact",
            )
        item = {
            "key": key,
            "name": _clean_text(finding.get("name"), limit=256),
            "severity": _clean_text(finding.get("severity"), limit=64),
            "status": status,
            "confirmed": status == "Confirmed",
            "confidence": _number(finding.get("confidence")),
            "category": _clean_text(finding.get("category"), limit=128),
            "host": _clean_text(finding.get("host"), limit=512),
            "port": _integer(finding.get("port")),
            "capability": _clean_text(finding.get("capability"), limit=128),
            "source_action": _clean_text(
                finding.get("source_action"), limit=256
            ),
            "phases": _clean_list(finding.get("phases"), limit=10, item_limit=32),
            "description": _clean_text(finding.get("description"), limit=2000),
            "remediation": _clean_text(finding.get("remediation"), limit=2000),
            "references": _clean_list(
                finding.get("references"), limit=20, item_limit=300
            ),
            "status_note": note,
            "evidence": {
                "replayable": replayable,
                "artifact": artifact_summary,
                "note": (
                    None
                    if replayable
                    else (
                        "artefact invalide ou non rejouable"
                        if artifact_summary is not None
                        else "aucun artefact rejouable"
                    )
                ),
            },
        }
        items.append(item)
        if item["confirmed"]:
            confirmed_total += 1
        status_key = status
        by_status[status_key] = by_status.get(status_key, 0) + 1
        severity_key = _clean_text(finding.get("severity"), limit=64) or "Unknown"
        by_severity[severity_key] = by_severity.get(severity_key, 0) + 1
    return {
        "items": items,
        "total": len(items),
        "confirmed": confirmed_total,
        "by_status": dict(sorted(by_status.items())),
        "by_severity": dict(sorted(by_severity.items())),
    }


def _heuristic_count(payload: Any) -> Optional[int]:
    if isinstance(payload, list):
        return len(payload)
    if isinstance(payload, Mapping):
        total = 0
        for value in payload.values():
            if value is True:
                total += 1
            elif isinstance(value, (list, tuple, Mapping)):
                total += len(value)
        return total
    return None


def _load_heuristics(
    out_dir: Path,
    issues: List[Dict[str, str]],
) -> Dict[str, Any]:
    phase4 = next(
        (
            item
            for item in _phase_directories(out_dir, issues)
            if item.name.startswith("phase4")
        ),
        None,
    )
    items: List[Dict[str, Any]] = []
    if phase4 is None:
        for name, _ in HEURISTIC_FILES:
            path = out_dir / "phase4-exploit" / name
            if path.exists():
                phase4 = path.parent
                break
    if phase4 is None:
        return {"available": False, "items": [], "total": 0}
    for filename, kind in HEURISTIC_FILES:
        path = phase4 / filename
        if not path.exists():
            continue
        if path.is_symlink():
            _add_issue(
                issues,
                "heuristics",
                "warning",
                f"{phase4.name}/{filename} is a symlink; skipped",
            )
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            _add_issue(
                issues,
                "heuristics",
                "warning",
                f"{phase4.name}/{filename} unreadable: {exc}",
            )
            continue
        except json.JSONDecodeError:
            _add_issue(
                issues,
                "heuristics",
                "warning",
                f"{phase4.name}/{filename} is not valid JSON",
            )
            continue
        count = _heuristic_count(payload)
        if count is None:
            _add_issue(
                issues,
                "heuristics",
                "warning",
                f"{phase4.name}/{filename} has unexpected JSON shape",
            )
            continue
        items.append(
            {
                "kind": kind,
                "file": f"{phase4.name}/{filename}",
                "label": "Heuristic",
                "status": "Suspected",
                "confirmed": False,
                "count": int(count),
            }
        )
    return {
        "available": bool(items),
        "items": items,
        "total": sum(item["count"] for item in items),
    }


def _build_reports(out_dir: Path) -> List[Dict[str, Any]]:
    reports: List[Dict[str, Any]] = []
    for name, label, fmt in REPORT_FILES:
        path = out_dir / name
        if path.is_symlink() or not path.is_file():
            continue
        reports.append(
            {
                "name": name,
                "label": label,
                "format": fmt,
                "href": f"/reports/{name}",
            }
        )
    return reports


def _recent_actions(
    raw: Mapping[str, Any],
    issues: List[Dict[str, str]],
) -> List[Dict[str, Any]]:
    history = raw.get("action_history")
    if history is None:
        return []
    if not isinstance(history, list):
        _add_issue(issues, "state.action_history", "warning", "action_history is not a list")
        return []
    rows: List[Dict[str, Any]] = []
    for item in history[-10:]:
        if not isinstance(item, Mapping):
            continue
        rows.append(
            {
                "action_id": _clean_text(item.get("action_id"), limit=256),
                "status": _clean_text(item.get("status"), limit=64),
                "outcome": _clean_text(item.get("outcome"), limit=64),
                "reason_code": _clean_text(item.get("reason_code"), limit=128),
                "reason": _clean_text(item.get("reason"), limit=500),
                "error": _clean_text(item.get("error"), limit=500),
                "duration_ms": _number(item.get("duration_ms")),
                "attempts": _integer(item.get("attempts")),
                "findings_before": _integer(item.get("findings_before")),
                "findings_after": _integer(item.get("findings_after")),
                "new_findings": _integer(item.get("new_findings")),
                "mode": _clean_text(item.get("mode"), limit=64),
                "impact_class": _clean_text(item.get("impact_class"), limit=64),
            }
        )
    return rows


def _queue_entries(
    approvals_path: Path,
    mission_id: str,
    now: datetime,
    raw: Mapping[str, Any],
    breaker: Mapping[str, Any],
    issues: List[Dict[str, str]],
) -> List[Dict[str, Any]]:
    queue: List[Dict[str, Any]] = []
    if approvals_path.exists():
        _, errors, requests = inspect_approval_ledger_readonly(approvals_path)
        if errors:
            _add_issue(
                issues,
                "approvals",
                "error",
                f"approval ledger integrity error: {errors[0]}",
            )
        else:
            for request in requests.values():
                if request.mission_id and request.mission_id != mission_id:
                    continue
                if request.effective_status(now) != ApprovalStatus.PENDING.value:
                    continue
                queue.append(
                    {
                        "queue_id": f"approval:{request.approval_id}",
                        "kind": "approval",
                        "approval_id": _clean_text(request.approval_id, limit=256),
                        "request_kind": _clean_text(request.kind, limit=64),
                        "status": "pending",
                        "action": _clean_text(request.action, limit=256),
                        "target": _clean_text(request.target, limit=1024),
                        "goal": _clean_text(request.goal, limit=128),
                        "tier": _clean_text(request.tier, limit=64),
                        "composite": _number(request.composite),
                        "authorization_scope": _clean_text(
                            request.authorization_scope, limit=64
                        ),
                        "reason": _clean_text(request.reason, limit=1000),
                        "created_at": _clean_text(request.issued_at, limit=64),
                        "expires_at": _clean_text(request.expires_at, limit=64),
                        "use_limit": _integer(request.max_uses),
                        "used_count": _integer(request.use_count),
                        "tone": "contextual",
                    }
                )
    raw_suspension = raw.get("suspension")
    breaker_state = breaker.get("state")
    suspension_state = (
        raw_suspension.get("state")
        if isinstance(raw_suspension, Mapping)
        else breaker_state
    )
    if isinstance(raw_suspension, Mapping) or breaker_state in (
        "suspended",
        "stopped",
        "open",
        "half_open",
    ):
        data: Mapping[str, Any] = (
            raw_suspension if isinstance(raw_suspension, Mapping) else {}
        )
        branch_id = _clean_text(
            data.get("branch_id", raw.get("branch_id")), limit=256
        )
        state = _clean_text(
            data.get("state", breaker_state), limit=64
        ) or "suspended"
        created_at = _clean_text(
            data.get("suspended_at")
            or data.get("opened_at")
            or breaker.get("suspended_at")
            or breaker.get("opened_at"),
            limit=64,
        )
        queue.append(
            {
                "queue_id": f"suspension:{branch_id or 'branch'}",
                "kind": "suspension",
                "branch_id": branch_id,
                "status": state,
                "action": None,
                "target": _clean_text(raw.get("target"), limit=1024),
                "reason_code": _clean_text(
                    data.get("reason_code", breaker.get("reason_code")),
                    limit=128,
                ),
                "reason": _clean_text(
                    data.get("reason", breaker.get("reason")), limit=1000
                ),
                "action_required": _clean_text(
                    data.get("action_required", breaker.get("action_required")),
                    limit=500,
                ),
                "scope": _clean_text(
                    data.get("scope", breaker.get("scope")), limit=512
                ),
                "created_at": created_at,
                "tone": _tone(state),
            }
        )
    queue.sort(
        key=lambda row: (
            str(row.get("created_at") or ""),
            str(row.get("queue_id") or ""),
        )
    )
    return queue


def _mission_section(raw: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "mission_id": _clean_text(raw.get("mission_id"), limit=256),
        "target": _clean_text(raw.get("target"), limit=2048),
        "goal": _clean_text(raw.get("goal"), limit=128),
        "status": _clean_text(raw.get("status"), limit=64),
        "iteration": _integer(raw.get("iteration")),
        "mandate_id": _clean_text(raw.get("mandate_id"), limit=256),
        "mandate_status": _clean_text(raw.get("mandate_status"), limit=64),
        "mandate_expires_at": _clean_text(
            raw.get("mandate_expires_at"), limit=64
        ),
        "started_at": _clean_text(raw.get("started_at"), limit=64),
        "updated_at": _clean_text(raw.get("updated_at"), limit=64),
        "finished_at": _clean_text(raw.get("finished_at"), limit=64),
        "safe_mode": _boolean(raw.get("safe_mode")),
        "no_exploit": _boolean(raw.get("no_exploit")),
        "stop_reason": _clean_text(raw.get("stop_reason"), limit=1000),
        "error": _clean_text(raw.get("error"), limit=1000),
        "pending_approval_id": _clean_text(
            raw.get("pending_approval_id"), limit=256
        ),
        "pending_action": _clean_text(raw.get("pending_action"), limit=256),
    }


def _integrity_status(issues: Iterable[Mapping[str, str]]) -> str:
    severity = 0
    for issue in issues:
        if issue.get("severity") == "error":
            severity = max(severity, 2)
        elif issue.get("severity") == "warning":
            severity = max(severity, 1)
    return ("ok", "warning", "error")[severity]


class ObservationService:
    """Builds deterministic, read-only snapshots for one mission."""

    def __init__(
        self,
        mission_dir: Any,
        *,
        clock: Optional[Callable[[], datetime]] = None,
        module_catalog_path: Optional[Any] = None,
        module_binding_plan: Optional[Any] = None,
    ):
        self.source_path = Path(mission_dir).expanduser()
        self.mission_dir, self.out_dir = resolve_mission_layout(self.source_path)
        self.clock = clock or _utc_now
        self.module_catalog_path = module_catalog_path
        self.module_binding_plan = module_binding_plan

    def build_snapshot(self) -> Dict[str, Any]:
        now = self.clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        raw, _state = _read_state(self.mission_dir)
        issues: List[Dict[str, str]] = []
        raw_metadata = raw.get("metadata")
        metadata: Dict[str, Any] = (
            raw_metadata if isinstance(raw_metadata, dict) else {}
        )
        gate_decision = _scan_gate_audit(
            self.out_dir / "gate-audit.jsonl", issues
        )
        mode_snapshot, mode_errors, _mode_events = (
            autonomy_mode.inspect_mode_readonly(
                self.mission_dir,
                mission_id=str(raw.get("mission_id", "")),
            )
        )
        for error in mode_errors:
            _add_issue(issues, "mode", "error", error)
        mode = _resolve_mode(metadata, mode_snapshot, raw, issues)
        notification_events, notification_errors = (
            notifications.inspect_notifications_readonly(
                notifications.default_notification_path(self.mission_dir),
                mission_id=str(raw.get("mission_id", "")),
            )
        )
        for error in notification_errors:
            _add_issue(issues, "notifications", "error", error)
        notification_section = {
            "count": len(notification_events),
            "unacked": sum(
                1 for event in notification_events if not event.get("acked")
            ),
            "events": notification_events,
        }
        breaker = _build_circuit_breaker(raw)
        branches = _build_branches(raw, breaker)
        try:
            runtime_projection = inspect_command_runtime_readonly(
                self.mission_dir,
                mission_id=str(raw.get("mission_id", "")),
                now=now,
            )
            commands_projection = runtime_projection["commands"]
            leases_projection = runtime_projection["leases"]
            for error in runtime_projection.get("errors", []):
                if isinstance(error, Mapping):
                    _add_issue(
                        issues,
                        str(error.get("section", "runtime")),
                        str(error.get("severity", "error")),
                        error.get("message", "runtime projection error"),
                    )
        except Exception as exc:
            _add_issue(
                issues,
                "runtime",
                "error",
                f"runtime projection failed: {type(exc).__name__}",
            )
            commands_projection = {
                "status": "error",
                "total": 0,
                "completed": 0,
                "failed": 0,
                "in_progress": 0,
                "recent": [],
            }
            leases_projection = {
                "status": "error",
                "active": [],
                "branches": [],
            }
        try:
            module_registry = load_module_registry(self.module_catalog_path)
            module_projection = project_module_registry(module_registry)
        except ModuleRegistryError as exc:
            _add_issue(
                issues,
                "modules",
                "error",
                f"module registry integrity error: {exc}",
            )
            modules_projection = {
                "status": "error",
                "total": 0,
                "items": [],
            }
            agents_projection = {
                "status": "error",
                "total": 0,
                "items": [],
            }
            bindings_projection = {
                "status": "error",
                "total": 0,
                "items": [],
            }
        except Exception as exc:
            _add_issue(
                issues,
                "modules",
                "error",
                f"module registry projection failed: {type(exc).__name__}",
            )
            modules_projection = {
                "status": "error",
                "total": 0,
                "items": [],
            }
            agents_projection = {
                "status": "error",
                "total": 0,
                "items": [],
            }
            bindings_projection = {
                "status": "error",
                "total": 0,
                "items": [],
            }
        else:
            modules_projection = module_projection["modules"]
            agents_projection = module_projection["agents"]
            binding_plan = (
                DEFAULT_BINDING_PLAN
                if self.module_binding_plan is None
                else self.module_binding_plan
            )
            try:
                binding_projection = inspect_module_bindings_readonly(
                    module_registry, binding_plan
                )
                bindings_projection = binding_projection["bindings"]
                for error in binding_projection.get("errors", []):
                    if isinstance(error, Mapping):
                        _add_issue(
                            issues,
                            str(error.get("section", "bindings")),
                            str(error.get("severity", "error")),
                            error.get(
                                "message", "module binding projection error"
                            ),
                        )
            except Exception as exc:
                _add_issue(
                    issues,
                    "bindings",
                    "error",
                    f"module binding projection failed: {type(exc).__name__}",
                )
                bindings_projection = {
                    "status": "error",
                    "total": 0,
                    "items": [],
                }
        budget = _build_budget(raw, gate_decision)
        detection = _build_detection(raw, gate_decision)
        graph = _project_graph(metadata, issues)

        trace_entry: Optional[Dict[str, Any]] = None
        trace_path = self.mission_dir / "trace.jsonl"
        try:
            has_trace = trace_path.exists() or bool(
                list_ops_archives(trace_path)
            )
        except OpsLogIntegrityError as exc:
            _add_issue(
                issues, "trace", "error", f"trace artifact invalid: {exc}"
            )
            has_trace = False
        if has_trace:
            try:
                trace = load_trace(trace_path)
                for decision in reversed(trace.decisions):
                    if isinstance(decision.get("plan"), Mapping):
                        trace_entry = {"plan": decision.get("plan")}
                        break
            except Exception as exc:
                _add_issue(issues, "trace", "error", f"trace artifact invalid: {exc}")

        journal_events: List[Dict[str, Any]] = []
        journal_path = self.mission_dir / "actions.jsonl"
        if journal_path.exists():
            journal = ActionJournal(
                journal_path,
                mission_id=str(raw.get("mission_id", "")),
            )
            try:
                journal_events = journal.replay_readonly()
            except Exception as exc:
                _add_issue(
                    issues,
                    "actions",
                    "error",
                    f"action journal integrity error: {exc}",
                )
                journal_events = []
            if journal.truncated_tail:
                _add_issue(
                    issues,
                    "actions",
                    "warning",
                    "action journal has an incomplete trailing record; ignored",
                )

        plan = _build_plan(raw, trace_entry, journal_events, issues)
        findings = _load_findings(self.out_dir, issues)
        heuristics = _load_heuristics(self.out_dir, issues)
        reports = _build_reports(self.out_dir)
        queue = _queue_entries(
            self.mission_dir / "approvals.jsonl",
            str(raw.get("mission_id", "")),
            now,
            raw,
            breaker,
            issues,
        )
        recent_actions = _recent_actions(raw, issues)
        network_section = None
        evidence_path = self.mission_dir / "network-evidence.jsonl"
        if evidence_path.exists() or evidence_path.is_symlink():
            try:
                from network_evidence import network_evidence_snapshot_readonly

                network_section = network_evidence_snapshot_readonly(
                    evidence_path,
                    expected_mission_id=str(raw.get("mission_id", "")),
                )
                for error in network_section.get("errors", []):
                    _add_issue(
                        issues,
                        "network",
                        "error",
                        f"network evidence integrity error: {error}",
                    )
            except Exception as exc:
                network_section = {
                    "status": "error",
                    "total": 0,
                    "records": 0,
                    "recent": [],
                    "errors": [f"network evidence inspection failed: {exc}"],
                }
                _add_issue(
                    issues,
                    "network",
                    "error",
                    f"network evidence inspection failed: {exc}",
                )
        payload = {
            "schema_version": OBSERVATION_SCHEMA_VERSION,
            "generated_at": _format_datetime(now),
            "read_only": True,
            "mission": _mission_section(raw),
            "mode": mode,
            "actor": _clean_text(metadata.get("actor"), limit=128),
            "agent": _clean_text(metadata.get("agent"), limit=128),
            "knowledge_refs": [],
            "branches": branches,
            "commands": commands_projection,
            "leases": leases_projection,
            "modules": modules_projection,
            "agents": agents_projection,
            "bindings": bindings_projection,
            "plan": plan,
            "budget": budget,
            "detection": detection,
            "circuit_breaker": breaker,
            "graph": graph,
            "findings": findings,
            "heuristics": heuristics,
            "reports": reports,
            "notifications": notification_section,
            "queue": queue,
            "recent_actions": recent_actions,
            "integrity": {
                "status": _integrity_status(issues),
                "issues": issues,
            },
        }
        if network_section is not None:
            payload["network"] = network_section
        return payload


def build_snapshot(
    mission_dir: Any,
    *,
    clock: Optional[Callable[[], datetime]] = None,
    module_catalog_path: Optional[Any] = None,
    module_binding_plan: Optional[Any] = None,
) -> Dict[str, Any]:
    return ObservationService(
        mission_dir,
        clock=clock,
        module_catalog_path=module_catalog_path,
        module_binding_plan=module_binding_plan,
    ).build_snapshot()
