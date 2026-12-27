#!/usr/bin/env python3
"""Mission control summary appended to default-first pentx reports."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, List

import findings_schema
from storage_retention import read_ops_log_lines

MARKER = "<!-- mission-control -->"
HTML_MARKER = "<!-- mission-control -->"
ACTION_OUTCOMES = (
    "Executed",
    "Compensated",
    "Simulated",
    "Suspended",
    "Denied",
    "Compensation-Failed",
)


def _redact_and_verify(text: str, label: str = "mission summary") -> str:
    try:
        redacted = findings_schema.redact_text(text)
        detected = findings_schema.find_secret_patterns(redacted)
    except findings_schema.SecretRedactionError as exc:
        raise findings_schema.SecretRedactionError(
            f"cannot verify redaction for {label}: {exc}"
        ) from exc
    if detected:
        raise findings_schema.SecretRedactionError(
            f"secret patterns detected in {label}: {', '.join(sorted(set(detected)))}"
        )
    return redacted


def _count_audit(path: Path, *, retention_path: Any = None) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    rows = read_ops_log_lines(path, retention_path=retention_path)
    for _source, _line_number, line in rows:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if not isinstance(row, dict):
            continue
        status = str(row.get("status", "unknown"))
        counts[status] = counts.get(status, 0) + 1
    return counts


def _session_rows(state: Any) -> List[str]:
    scope = getattr(state, "scope_context", {}) or {}
    workspace = str(getattr(state, "out_dir", ""))
    rows = [
        "| Field | Value |",
        "|---|---|",
        f"| Session | `{getattr(state, 'session_id', '')}` |",
        f"| Mission | `{getattr(state, 'mission_id', '')}` |",
        f"| Workspace | `{workspace}` |",
        f"| Execution manifest | `{Path(workspace) / 'mission' / 'execution.json'}` |",
        f"| Decision trace | `{Path(workspace) / 'mission' / 'trace.jsonl'}` |",
        f"| Goal | `{getattr(state, 'goal', '')}` |",
        f"| Scope | {', '.join(scope.get('scope', [])) or '(none)'} |",
        f"| Excluded | {', '.join(scope.get('excluded', [])) or '(none)'} |",
        f"| Quarantined/visible | {', '.join(scope.get('quarantined', [])) or '(none)'} |",
        f"| Ports | {', '.join(str(port) for port in scope.get('ports', []))} |",
        f"| Scope source | `{scope.get('source', '')}` |",
    ]
    return rows


def _profile_rows(state: Any) -> List[str]:
    profile = getattr(state, "target_profile", {}) or {}
    rows = ["| Field | Value |", "|---|---|"]
    if not profile:
        rows.append("| Inferred profile | pending |")
        return rows
    services = profile.get("services", []) or []
    rendered_services = ", ".join(
        f"{'https' if item.get('tls') else 'http'}://"
        f"{item.get('host', '')}:{item.get('port', '')}"
        for item in services
        if isinstance(item, dict)
    )
    rows.extend(
        [
            f"| Target | `{profile.get('target', '')}` |",
            f"| Host | `{profile.get('host', '')}` |",
            f"| Services | {rendered_services or '(none)'} |",
            f"| Technologies | {', '.join(profile.get('technologies', [])) or '(none)'} |",
            f"| WAF | {', '.join(profile.get('waf', [])) or '(none)'} |",
            f"| CDN | {', '.join(profile.get('cdn', [])) or '(none)'} |",
            f"| Auth surfaces | {', '.join(profile.get('auth_surfaces', [])) or '(none)'} |",
            f"| Capabilities | {', '.join(profile.get('capabilities', [])) or '(none)'} |",
        ]
    )
    return rows


def _calibration_rows(state: Any) -> List[str]:
    calibration = getattr(state, "calibration", {}) or {}
    if not calibration:
        return ["Baseline calibration was not run for this mission."]
    rate_limit = calibration.get("rate_limit")
    concurrency = calibration.get("concurrency")
    samples = calibration.get("sample_count", len(calibration.get("samples", []) or []))
    reason = " ".join(str(calibration.get("reason", "") or "").split())
    reason = reason.replace("|", "\\|") or "(none)"
    rows = [
        "| Field | Value |",
        "|---|---|",
        f"| State | `{calibration.get('state', '')}` |",
        f"| Fallback | `{bool(calibration.get('fallback', False))}` |",
        f"| Reason | {reason} |",
        f"| Samples | {samples} |",
        f"| Elapsed | {calibration.get('elapsed_seconds', 0)} / "
        f"{calibration.get('max_duration_seconds', '')} s |",
        f"| Enforced rate limit | {rate_limit if rate_limit is not None else '(policy profile)'} |",
        "| Enforced concurrency | "
        f"{concurrency if concurrency is not None else '(policy profile)'} |",
    ]
    return rows


def _coverage_rows(state: Any) -> List[str]:
    coverage = getattr(state, "coverage", {}) or {}
    entries = coverage.get("entries", []) or []
    rows = [
        "| Domain | Total | Covered | Pending | Blocked | N/A | Coverage |",
        "|---|---|---|---|---|---|---|",
    ]
    if not entries:
        rows.append("| pending | 0 | 0 | 0 | 0 | 0 | 0% |")
        return rows
    domains: Dict[str, Dict[str, int]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        domain = str(entry.get("domain", "custom"))
        bucket = domains.setdefault(
            domain,
            {"total": 0, "covered": 0, "pending": 0, "blocked": 0, "n/a": 0},
        )
        bucket["total"] += 1
        status = str(entry.get("status", "uncovered"))
        if status == "covered":
            bucket["covered"] += 1
        elif status == "not_applicable":
            bucket["n/a"] += 1
        elif status == "blocked":
            bucket["blocked"] += 1
        else:
            bucket["pending"] += 1
    for domain in sorted(domains):
        bucket = domains[domain]
        active = bucket["total"] - bucket["n/a"]
        percent = (bucket["covered"] / active * 100) if active else 0.0
        rows.append(
            f"| `{domain}` | {bucket['total']} | {bucket['covered']} | "
            f"{bucket['pending']} | {bucket['blocked']} | {bucket['n/a']} | "
            f"{percent:.0f}% |"
        )
    return rows


def _graph_rows(state: Any) -> List[str]:
    metadata = getattr(state, "metadata", None) or {}
    if not isinstance(metadata, dict):
        return []
    graph = metadata.get("graph")
    if not isinstance(graph, dict) or not graph:
        return []
    snapshot = graph.get("snapshot")
    if not isinstance(snapshot, dict):
        snapshot = {}
    delta = graph.get("last_delta")
    if not isinstance(delta, dict):
        delta = {}
    rows = [
        "| Field | Value |",
        "|---|---|",
        f"| Status | `{graph.get('status', 'ok')}` |",
        f"| Graph degraded | `{bool(graph.get('graph_degraded', False))}` |",
        f"| Graph version | {graph.get('graph_version', 0)} |",
        f"| Nodes | {graph.get('nodes', 0)} |",
        f"| Edges | {graph.get('edges', 0)} |",
        f"| Evidence nodes | {graph.get('evidence_nodes', 0)} |",
        f"| Finding nodes | {graph.get('finding_nodes', 0)} |",
        f"| Events path | `{graph.get('events_path', '')}` |",
        f"| Snapshot path | `{snapshot.get('path', graph.get('snapshot_path', ''))}` |",
        f"| Snapshot status | `{snapshot.get('status', '')}` |",
        f"| Snapshot version | {snapshot.get('written_version', 0)} |",
        f"| Snapshot phase | {snapshot.get('phase', 0)} |",
        f"| Snapshot fallback | `{bool(snapshot.get('fallback', False))}` |",
        f"| Last sync | `{graph.get('last_sync_at', '')}` |",
        f"| Last delta events | {delta.get('events_appended', 0)} |",
        f"| Missing correlations | "
        f"{len(graph.get('missing_correlations', []) or [])} |",
        f"| Uncertainties | {len(graph.get('uncertainties', []) or [])} |",
        f"| Warnings | {len(graph.get('warnings', []) or [])} |",
    ]
    performance = graph.get("performance")
    if isinstance(performance, dict) and performance:
        budget = performance.get("budget")
        budget_ms = ""
        if isinstance(budget, dict):
            budget_ms = f"{float(budget.get('graph_load_plan_ms', 0) or 0):.0f} ms"
        reasons = performance.get("reasons") or []
        cache = performance.get("cost_cache")
        cache_size = cache.get("size", 0) if isinstance(cache, dict) else 0
        rows.extend(
            [
                f"| Performance mode | `{performance.get('mode', 'normal')}` |",
                f"| Graph load | {float(performance.get('graph_load_ms', 0) or 0):.1f} ms |",
                f"| Last plan | {float(performance.get('last_plan_ms', 0) or 0):.1f} ms |",
                f"| Load+plan budget | {budget_ms or '(none)'} |",
                f"| Performance reasons | `{', '.join(str(item) for item in reasons) or 'none'}` |",
                f"| Cost cache entries | {cache_size} |",
                f"| Last benchmark | `{performance.get('last_benchmark') or 'not recorded'}` |",
            ]
        )
    export = graph.get("export")
    if isinstance(export, dict) and export:
        rows.extend(
            [
                f"| Export path | `{export.get('path', '')}` |",
                f"| Export status | `{export.get('status', '')}` |",
            ]
        )
    error = str(graph.get("error", "") or "")
    if error:
        rows.append(f"| Error | {error.replace('|', '/')} |")
    planner = metadata.get("planner")
    if isinstance(planner, dict) and planner:
        rows.extend(
            [
                f"| Planner degraded | `{bool(planner.get('degraded', False))}` |",
                f"| Planner fallback | `{planner.get('fallback_reason') or 'none'}` |",
                f"| Planner graph degraded | `{bool(planner.get('graph_degraded', False))}` |",
            ]
        )
    return rows


def _circuit_breaker_rows(state: Any) -> List[str]:
    snapshot = getattr(state, "circuit_breaker", {}) or {}
    suspension = getattr(state, "suspension", None) or {}
    rows = ["| Field | Value |", "|---|---|"]
    if not snapshot and not suspension:
        rows.append("| Circuit breaker | pending |")
        return rows

    def cell(value: Any) -> str:
        return " ".join(str(value).split()).replace("|", "\\|")

    breaker_state = cell(
        snapshot.get("state") or suspension.get("state") or "unknown"
    )
    reason = cell(snapshot.get("reason") or suspension.get("reason") or "(none)")
    reason_code = cell(
        snapshot.get("reason_code") or suspension.get("reason_code") or "(none)"
    )
    scope = cell(
        snapshot.get("scope") or suspension.get("scope") or ""
    ) or "(none)"
    suspended_at = cell(
        snapshot.get("suspended_at") or suspension.get("suspended_at") or ""
    ) or "(none)"
    action_required = cell(
        snapshot.get("action_required") or suspension.get("action_required") or ""
    ) or "(none)"
    rows.extend(
        [
            f"| Branch | `{cell(getattr(state, 'branch_id', 'main'))}` |",
            f"| Branch state | `{cell(getattr(state, 'branch_state', 'active'))}` |",
            f"| Breaker state | `{breaker_state}` |",
            f"| Reason code | `{reason_code}` |",
            f"| Reason | {reason} |",
            f"| Scope | {scope} |",
            f"| Suspended at | {suspended_at} |",
            f"| Action required | {action_required} |",
            f"| Budget remaining | {cell(snapshot.get('budget_remaining', suspension.get('budget_remaining', 0)))} |",
            "| Budget consumed | "
            f"{cell(snapshot.get('budget_committed', suspension.get('budget_committed', 0)))}/"
            f"{cell(snapshot.get('budget_limit', suspension.get('budget_limit', 0)))} |",
            f"| Budget ratio | {cell(snapshot.get('budget_ratio', suspension.get('budget_ratio', 0.0)))} |",
            f"| Detection score | {cell(snapshot.get('detection_score', 0.0))} / "
            f"{cell(snapshot.get('detection_ceiling', 0.0))} |",
            "| Cooldown remaining (s) | "
            f"{cell(snapshot.get('cooldown_remaining_seconds', suspension.get('cooldown_remaining_seconds', 0.0)))} |",
            f"| Probe in flight | `{bool(snapshot.get('probe_in_flight', suspension.get('probe_in_flight', False)))}` |",
            f"| Co-pilot suspension | `{bool(suspension)}` |",
        ]
    )
    return rows


def _action_outcome(item: Any) -> str:
    if not isinstance(item, dict):
        return ""
    explicit = str(item.get("outcome", "") or "").strip()
    if explicit:
        return explicit
    status = str(item.get("status", "") or "").strip()
    if status in (
        "Executed",
        "Compensated",
        "Simulated",
        "Suspended",
        "Denied",
        "Compensation-Failed",
        "Failed",
    ):
        return status
    if status in ("compensation_failed",):
        return "Compensation-Failed"
    if status in ("awaiting_approval", "halted"):
        return "Suspended"
    if status in ("blocked", "denied", "skipped"):
        decision = item.get("decision")
        if isinstance(decision, dict) and str(
            decision.get("status", "")
        ) in ("awaiting_approval", "suspended"):
            return "Suspended"
        return "Denied"
    compensation = item.get("compensation")
    if isinstance(compensation, dict):
        comp_status = str(compensation.get("status", "") or "")
        if comp_status in (
            "Compensated",
            "Simulated",
            "Compensation-Failed",
        ):
            return comp_status
    if status == "error":
        return "Failed"
    if status in ("completed", "adapted", "resisted"):
        directive = item.get("directive")
        if isinstance(directive, dict):
            constraints = directive.get("constraints") or {}
            profile = directive.get("profile") or {}
            if bool(constraints.get("dry_run")) or (
                isinstance(profile, dict) and bool(profile.get("dry_run"))
            ):
                return "Simulated"
        return "Executed"
    return status


def _action_outcome_rows(history: List[Any]) -> List[str]:
    counts: Dict[str, int] = {}
    for item in history:
        outcome = _action_outcome(item)
        if outcome:
            counts[outcome] = counts.get(outcome, 0) + 1
    rows = ["| Outcome | Count |", "|---|---|"]
    if not counts:
        rows.append("| none | 0 |")
        return rows
    ordered = list(ACTION_OUTCOMES)
    ordered.extend(sorted(name for name in counts if name not in ACTION_OUTCOMES))
    for outcome in ordered:
        if outcome in counts:
            rows.append(f"| `{outcome}` | {counts[outcome]} |")
    return rows


def _authorization_rows(state: Any) -> List[str]:
    authorization = getattr(state, "human_authorization", None) or {}
    rows = ["| Field | Value |", "|---|---|"]
    if not authorization:
        rows.append("| Human authorization | none (plan not approved) |")
        return rows
    rows.extend(
        [
            f"| Approval ID | `{authorization.get('approval_id', '')}` |",
            f"| Operator | `{authorization.get('operator', '')}` |",
            f"| Scope | `{authorization.get('scope', '')}` |",
            f"| Actions | {', '.join(authorization.get('actions', [])) or 'all mission actions'} |",
            f"| Source | `{authorization.get('source', '')}` |",
            f"| Approved at | `{authorization.get('approved_at', '')}` |",
            f"| Revoked at | `{authorization.get('revoked_at', '') or '(active)'}` |",
        ]
    )
    history = list(getattr(state, "human_authorizations", []) or [])
    if history:
        rows.append(f"| Recorded decisions | {len(history)} |")
    return rows


def build_summary(state: Any, audit_path: Any = None) -> str:
    out_dir = Path(getattr(state, "out_dir", "output"))
    audit = _count_audit(Path(audit_path) if audit_path else out_dir / "gate-audit.jsonl")
    history = list(getattr(state, "action_history", []) or [])
    finding_keys = list(getattr(state, "finding_keys", []) or [])

    lines = [
        MARKER,
        "# Mission Control",
        "",
        f"- **Session:** `{getattr(state, 'session_id', '')}`",
        f"- **Mission:** `{getattr(state, 'mission_id', '')}`",
        f"- **Target:** `{getattr(state, 'target', '')}`",
        f"- **Goal:** `{getattr(state, 'goal', '')}`",
        f"- **Skill packs:** {', '.join(getattr(state, 'skill_packs', []) or ['core'])}",
        f"- **Status:** `{getattr(state, 'status', '')}`",
        f"- **Iterations:** {getattr(state, 'iteration', 0)}",
        f"- **Findings:** {getattr(state, 'findings_count', 0)}",
        f"- **Stop reason:** {getattr(state, 'stop_reason', '') or '(none)'}",
        f"- **Pending approval:** `{getattr(state, 'pending_approval_id', '') or '(none)'}`",
        f"- **Started:** `{getattr(state, 'started_at', '')}`",
        f"- **Finished:** `{getattr(state, 'finished_at', '') or ''}`",
        "",
        "## Session & Scope",
        "",
    ]
    lines.extend(_session_rows(state))
    lines.extend(["", "## Target Profile", ""])
    lines.extend(_profile_rows(state))
    lines.extend(["", "## Baseline Calibration", ""])
    lines.extend(_calibration_rows(state))
    lines.extend(["", "## Coverage Matrix", ""])
    lines.extend(_coverage_rows(state))
    graph_rows = _graph_rows(state)
    if graph_rows:
        lines.extend(["", "## Asset Graph", ""])
        lines.extend(graph_rows)
    lines.extend(["", "## Circuit Breaker & Suspension", ""])
    lines.extend(_circuit_breaker_rows(state))
    lines.extend(["", "## Human Authorization", ""])
    lines.extend(_authorization_rows(state))
    lines.extend(
        [
            "",
            "## Gate Decisions",
            "",
            "| Status | Count |",
            "|---|---|",
        ]
    )
    if audit:
        for status, count in sorted(audit.items()):
            lines.append(f"| `{status}` | {count} |")
    else:
        lines.append("| none | 0 |")
    lines.extend(["", "## Action Outcomes", ""])
    lines.extend(_action_outcome_rows(history))
    lines.extend(
        [
            "",
            "## OODA Timeline",
            "",
            "| # | Action | Status | Mode | Attempts | New findings | Duration | Note |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    if history:
        for index, item in enumerate(history, start=1):
            note = item.get("error") or item.get("reason") or ""
            lines.append(
                f"| {index} | `{item.get('action_id', '')}` | "
                f"`{_action_outcome(item)}` | `{item.get('mode', '')}` | "
                f"{item.get('attempts', 1)} | {item.get('new_findings', 0)} | "
                f"{item.get('duration_ms', 0):.0f} ms | {note} |"
            )
    else:
        lines.append("| - | none | - | - | - | 0 | - | - |")
    notices = list(getattr(state, "operator_notices", []) or [])
    lines.extend(["", "## Operator Notices", ""])
    if notices:
        for item in notices:
            lines.append(
                f"- `{item.get('action_id', '')}` [{item.get('mode', '')}/"
                f"{item.get('impact_class', '')}]: {item.get('notice', '')}"
            )
    else:
        lines.append("- none")
    resistance = list(getattr(state, "resistance_observations", []) or [])
    lines.extend(["", "## Resistance Observations", ""])
    if resistance:
        for item in resistance:
            signal = item.get("signal", {}) or {}
            notes = "; ".join(signal.get("notes", []) or [])
            detection = item.get("detection", {}) or {}
            suffix = ""
            if detection:
                suffix = (
                    f" score={detection.get('detection_score', 0)}"
                    f" policy={detection.get('detection_policy_version', '')}"
                )
                signals = detection.get("detection_signals", []) or []
                if signals:
                    suffix += " signals=" + ",".join(str(x) for x in signals)
            lines.append(
                f"- `{item.get('action_id', '')}` status=`{item.get('status', '')}` "
                f"attempts={item.get('attempts', 1)}: {notes or 'signal detected'}"
                f"{suffix}"
            )
    else:
        lines.append("- none")
    lines.extend(["", "## Finding Keys", ""])
    if finding_keys:
        for key in finding_keys:
            lines.append(f"- `{key}`")
    else:
        lines.append("- none")
    lines.append("")
    return _redact_and_verify("\n".join(lines), "mission summary")


def _append_text(path: Path, section: str) -> None:
    if not path.exists():
        return
    text = path.read_text(errors="replace")
    if MARKER in text:
        return
    combined = text.rstrip() + "\n\n---\n\n" + section
    safe_text = _redact_and_verify(combined, f"{path.name} mission section")
    path.write_text(safe_text)


def _append_html(path: Path, section: str) -> None:
    if not path.exists():
        return
    text = path.read_text(errors="replace")
    if HTML_MARKER in text:
        return
    safe = html.escape(section, quote=True)
    block = (
        f"\n<section id=\"mission-control\">{HTML_MARKER}"
        f"<h2>Mission Control</h2><pre>{safe}</pre></section>\n"
    )
    combined = text.replace("</body>", block + "</body>")
    safe_text = _redact_and_verify(combined, f"{path.name} mission section")
    path.write_text(safe_text)


def _text_items(value: Any) -> List[str]:
    if value is None or value == "" or value == []:
        return []
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            if item is None or item == "" or item == [] or item == {}:
                continue
            items.append(f"{key}: {item}")
        return items
    if isinstance(value, (list, tuple, set)):
        items = []
        for item in value:
            if isinstance(item, dict):
                rendered = "; ".join(
                    f"{key}={item[key]}"
                    for key in sorted(item)
                    if item[key] not in (None, "", [], {})
                )
                if rendered:
                    items.append(rendered)
            elif item not in (None, ""):
                items.append(str(item))
        return items
    text = " ".join(str(value).split())
    return [text] if text else []


def build_executive_context(state: Any, audit_path: Any = None) -> Dict[str, Any]:
    scope_context = getattr(state, "scope_context", {}) or {}
    context: Dict[str, Any] = {
        "mission_id": str(getattr(state, "mission_id", "") or ""),
        "session_id": str(getattr(state, "session_id", "") or ""),
        "goal": str(getattr(state, "goal", "") or ""),
        "status": str(getattr(state, "status", "") or ""),
        "stop_reason": str(getattr(state, "stop_reason", "") or ""),
        "branch_id": str(getattr(state, "branch_id", "main") or "main"),
        "branch_state": str(getattr(state, "branch_state", "active") or "active"),
        "safe_mode": bool(getattr(state, "safe_mode", False)),
        "no_exploit": bool(getattr(state, "no_exploit", False)),
        "scope": {
            "scope": list(scope_context.get("scope", []) or []),
            "excluded": list(scope_context.get("excluded", []) or []),
            "quarantined": list(scope_context.get("quarantined", []) or []),
            "ports": list(scope_context.get("ports", []) or []),
            "source": str(scope_context.get("source", "") or ""),
        },
    }
    target = str(getattr(state, "target", "") or "")
    if target:
        context["target"] = target
    authorization = getattr(state, "human_authorization", None)
    if isinstance(authorization, dict) and authorization:
        auth_summary = {
            key: authorization.get(key)
            for key in (
                "approval_id",
                "operator",
                "scope",
                "actions",
                "source",
                "approved_at",
                "revoked_at",
            )
            if authorization.get(key) not in (None, "", [], {})
        }
        if authorization.get("revoked_at"):
            auth_summary["status"] = "revoked"
        else:
            auth_summary["status"] = str(authorization.get("status") or "active")
        context["authorization"] = auth_summary
    else:
        context["authorization"] = {"summary": "none recorded (plan not approved)"}
    mandate_id = str(getattr(state, "mandate_id", "") or "")
    mandate_status = str(getattr(state, "mandate_status", "") or "")
    mandate_expires = str(getattr(state, "mandate_expires_at", "") or "")
    if mandate_id or mandate_status or mandate_expires:
        context["mandate"] = {
            "mandate_id": mandate_id,
            "status": mandate_status,
            "expires_at": mandate_expires,
        }
    history = list(getattr(state, "action_history", []) or [])
    outcomes: Dict[str, int] = {}
    for item in history:
        outcome = _action_outcome(item)
        if outcome:
            outcomes[outcome] = outcomes.get(outcome, 0) + 1
    if outcomes:
        context["action_outcomes"] = outcomes
    suspension = getattr(state, "suspension", None)
    if isinstance(suspension, dict) and suspension:
        context["suspension"] = dict(suspension)
    circuit_breaker = getattr(state, "circuit_breaker", {}) or {}
    if isinstance(circuit_breaker, dict) and circuit_breaker:
        context["circuit_breaker"] = {
            key: circuit_breaker.get(key)
            for key in (
                "state",
                "status",
                "reason",
                "reason_code",
                "scope",
                "suspended_at",
                "budget_remaining",
                "budget_committed",
                "budget_limit",
            )
            if circuit_breaker.get(key) not in (None, "")
        }
    budget: Dict[str, Any] = {}
    for source in (suspension, circuit_breaker):
        if not isinstance(source, dict):
            continue
        for key in (
            "budget_remaining",
            "budget_committed",
            "budget_limit",
            "budget_ratio",
        ):
            if key in source and key not in budget:
                budget[key] = source[key]
    budget_seconds = getattr(state, "budget_seconds", None)
    if budget_seconds not in (None, ""):
        budget["budget_seconds"] = budget_seconds
    if budget:
        context["budget"] = budget

    uncertainties: List[str] = []
    data_gaps: List[str] = []
    degraded: List[str] = []
    limitations: List[str] = []
    metadata = getattr(state, "metadata", {}) or {}
    if isinstance(metadata, dict):
        graph = metadata.get("graph")
        graph_conflicts = graph.get("confidence") if isinstance(graph, dict) else None
        confidence_source = (
            graph_conflicts
            if isinstance(graph_conflicts, dict)
            else metadata.get("confidence")
        )
        if isinstance(graph, dict) and graph:
            if graph.get("graph_degraded"):
                degraded.append("Asset graph degraded")
            graph_status = str(graph.get("status", "") or "")
            if graph_status and graph_status not in ("ok", "pass"):
                degraded.append(f"Asset graph status: {graph_status}")
            uncertainties.extend(_text_items(graph.get("uncertainties")))
            limitations.extend(
                f"Graph warning: {item}"
                for item in _text_items(graph.get("warnings"))
            )
        if isinstance(confidence_source, dict) and confidence_source:
            selected = {
                key: confidence_source.get(key)
                for key in (
                    "policy_version",
                    "node_count",
                    "edge_count",
                    "min_confidence",
                    "max_confidence",
                    "conflict_nodes",
                    "conflict_edges",
                    "stale_nodes",
                    "stale_edges",
                )
                if confidence_source.get(key) not in (None, "")
            }
            if selected:
                context["confidence"] = selected
            conflicts = int(confidence_source.get("conflict_nodes", 0) or 0) + int(
                confidence_source.get("conflict_edges", 0) or 0
            )
            if conflicts:
                uncertainties.append(
                    f"Graph confidence conflicts: {conflicts} node/edge item(s)"
                )
        if not isinstance(graph, dict):
            uncertainties.extend(_text_items(metadata.get("uncertainties")))
            if metadata.get("graph_degraded"):
                degraded.append("Asset graph degraded")
        planner = metadata.get("planner")
        if isinstance(planner, dict) and planner:
            if planner.get("degraded"):
                fallback = str(planner.get("fallback_reason", "") or "")
                degraded.append(
                    "Planner degraded"
                    + (f" ({fallback})" if fallback else "")
                )
            if planner.get("graph_degraded"):
                degraded.append("Planner used degraded graph data")
    calibration = getattr(state, "calibration", {}) or {}
    if isinstance(calibration, dict) and calibration:
        if calibration.get("fallback") or str(calibration.get("state", "")) == "fallback":
            reason = str(calibration.get("reason", "") or "fallback")
            degraded.append(f"Baseline calibration fallback: {reason}")
    coverage = getattr(state, "coverage", {}) or {}
    if isinstance(coverage, dict):
        entries = coverage.get("entries", []) or []
        pending = 0
        blocked = 0
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            status = str(entry.get("status", "uncovered"))
            if status == "blocked":
                blocked += 1
            elif status not in ("covered", "not_applicable"):
                pending += 1
        if pending or blocked:
            data_gaps.append(
                f"Coverage matrix: {pending} pending, {blocked} blocked entries"
            )
    if context["safe_mode"]:
        limitations.append("Safe mode enabled")
    if context["no_exploit"]:
        limitations.append("Controlled exploit validation disabled (--no-exploit)")
    if uncertainties:
        context["uncertainties"] = _text_items(uncertainties)
    if data_gaps:
        context["data_gaps"] = _text_items(data_gaps)
    if degraded:
        context["degraded"] = _text_items(degraded)
    if limitations:
        context["limitations"] = _text_items(limitations)
    return context


def _write_exec_summary(out: Path, state: Any) -> None:
    import report_gen

    phase_dirs = [path for path in sorted(out.glob("phase*")) if path.is_dir()]
    findings = report_gen.load_all(phase_dirs)
    if not findings:
        merged_path = out / "findings-merged.json"
        if merged_path.exists():
            try:
                merged = json.loads(merged_path.read_text(errors="replace"))
            except Exception:
                merged = []
            if isinstance(merged, list):
                for row in merged:
                    if not isinstance(row, dict):
                        continue
                    item = dict(row)
                    item.setdefault("_pentx_base_dir", str(out))
                    findings.append(item)
    target = str(getattr(state, "target", "") or "target")
    context = build_executive_context(state)
    exec_md = report_gen.build_exec_summary(findings, target, context=context)
    exec_html = report_gen.build_exec_summary_html(
        findings, target, md_text=exec_md, context=context
    )
    (out / "exec-summary.md").write_text(exec_md)
    (out / "exec-summary.html").write_text(exec_html)


def write_summary(out_dir: Any, state: Any, audit_path: Any = None) -> Path:
    out = Path(out_dir)
    mission_dir = out / "mission"
    mission_dir.mkdir(parents=True, exist_ok=True)
    section = build_summary(state, audit_path=audit_path or out / "gate-audit.jsonl")
    summary_path = mission_dir / "summary.md"
    summary_path.write_text(section)
    _append_text(out / "report.md", section)
    _append_html(out / "report.html", section)
    _write_exec_summary(out, state)
    return summary_path
