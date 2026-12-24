#!/usr/bin/env python3
"""Read-only CLI for pentx mission observatory snapshots."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

from approval_api import ApprovalAuthError
from observation_service import ObservationError, ObservationService


DEFAULT_LABEL = "non renseigné"


def _text(value: Any) -> str:
    if value is None or value == "":
        return DEFAULT_LABEL
    return str(value).replace("\r", " ").replace("\n", " ")


def _number(value: Any) -> str:
    if value is None:
        return DEFAULT_LABEL
    if isinstance(value, float):
        return f"{value:.4f}".rstrip("0").rstrip(".")
    return str(value)


def _ratio(value: Any) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return DEFAULT_LABEL
    return f"{value * 100:.1f} %"


def _yes_no(value: Any) -> str:
    if value is True:
        return "oui"
    if value is False:
        return "non"
    return DEFAULT_LABEL


def render_snapshot(payload: Dict[str, Any]) -> str:
    mission = payload.get("mission") or {}
    mode = payload.get("mode") or {}
    plan = payload.get("plan") or {}
    budget = payload.get("budget") or {}
    detection = payload.get("detection") or {}
    breaker = payload.get("circuit_breaker") or {}
    graph = payload.get("graph") or {}
    findings = payload.get("findings") or {}
    heuristics = payload.get("heuristics") or {}
    integrity = payload.get("integrity") or {}

    lines: List[str] = []
    lines.append("=== Pentx Observatoire (lecture seule) ===")
    lines.append(f"Généré : {_text(payload.get('generated_at'))}")
    lines.append("")

    lines.append("Mission")
    lines.append(
        f"  id={_text(mission.get('mission_id'))}  cible={_text(mission.get('target'))}  "
        f"objectif={_text(mission.get('goal'))}  statut={_text(mission.get('status'))}"
    )
    lines.append(
        f"  itération={_text(mission.get('iteration'))}  "
        f"mandat={_text(mission.get('mandate_id'))} ({_text(mission.get('mandate_status'))})  "
        f"expire={_text(mission.get('mandate_expires_at'))}"
    )
    lines.append(
        f"  safe_mode={_yes_no(mission.get('safe_mode'))}  "
        f"no_exploit={_yes_no(mission.get('no_exploit'))}  "
        f"arrêt={_text(mission.get('stop_reason'))}  erreur={_text(mission.get('error'))}"
    )
    actor = payload.get("actor")
    agent = payload.get("agent")
    if actor is not None or agent is not None:
        lines.append(
            f"  acteur={_text(actor)}  agent={_text(agent)}"
        )
    lines.append("")

    recorded = "enregistré" if mode.get("recorded") else "non enregistré (défaut)"
    lines.append(
        f"Mode : {_text(mode.get('label'))} — {recorded} "
        f"(source={_text(mode.get('source'))})"
    )
    if mode.get("note"):
        lines.append(f"  note : {_text(mode.get('note'))}")
    if mode.get("warning"):
        lines.append(f"  avertissement : {_text(mode.get('warning'))}")
    lines.append("")

    lines.append("Branches")
    branches = payload.get("branches") or []
    if not branches:
        lines.append(f"  {DEFAULT_LABEL}")
    for branch in branches:
        suspended = " (suspendue)" if branch.get("suspended") else ""
        lines.append(
            f"  - {_text(branch.get('branch_id'))}: {_text(branch.get('state'))}"
            f" [ton={_text(branch.get('tone'))}]{suspended}"
        )
    lines.append("")

    lines.append("Action courante / plan")
    if not plan.get("recorded"):
        lines.append(f"  {DEFAULT_LABEL} (aucune action enregistrée)")
    else:
        lines.append(
            f"  statut={_text(plan.get('status'))}  source={_text(plan.get('source'))}  "
            f"action={_text(plan.get('action_id'))}  cible={_text(plan.get('target'))}"
        )
        lines.append(
            f"  tier={_text(plan.get('tier'))}  coût={_number(plan.get('expected_cost'))}  "
            f"valeur={_number(plan.get('expected_value'))}  "
            f"confiance_min={_number(plan.get('min_confidence'))}"
        )
        lines.append(
            f"  dégradé={_yes_no(plan.get('degraded'))}  "
            f"raison_repli={_text(plan.get('fallback_reason'))}  "
            f"graphe_dégradé={_yes_no(plan.get('graph_degraded'))}"
        )
        if plan.get("rationale"):
            lines.append(f"  rationale : {_text(plan.get('rationale'))}")
        if plan.get("pending_approval_id") or plan.get("pending_action"):
            lines.append(
                f"  approbation_attente={_text(plan.get('pending_approval_id'))}  "
                f"action_attente={_text(plan.get('pending_action'))}"
            )
        alternatives = plan.get("alternatives") or []
        if alternatives:
            lines.append("  Alternatives rejetées :")
            for choice in alternatives:
                lines.append(
                    f"    - {_text(choice.get('action_id'))}: "
                    f"{_text(choice.get('reason_rejected'))} "
                    f"(coût={_number(choice.get('expected_cost'))}, "
                    f"tier={_text(choice.get('tier'))})"
                )
    lines.append("")

    lines.append("Budget")
    if not budget.get("recorded"):
        lines.append(f"  {DEFAULT_LABEL}")
    else:
        lines.append(
            f"  requêtes restantes={_text(budget.get('requests_remaining'))} / "
            f"limite={_text(budget.get('requests_limit'))}  "
            f"engagées={_text(budget.get('requests_committed'))}  "
            f"réservées={_text(budget.get('requests_reserved'))}  "
            f"réglées={_text(budget.get('requests_settled'))}"
        )
        lines.append(
            f"  concurrence dispo={_text(budget.get('concurrency_available'))} / "
            f"limite={_text(budget.get('concurrency_limit'))}  "
            f"destructif restant={_number(budget.get('destructive_remaining'))} / "
            f"limite={_number(budget.get('destructive_limit'))}"
        )
        lines.append(
            f"  ratio={_ratio(budget.get('budget_ratio'))}  "
            f"epoch={_text(budget.get('epoch'))}  "
            f"policy_version={_text(budget.get('policy_version'))}  "
            f"source={_text(budget.get('source'))}"
        )
    lines.append("")

    lines.append("Détection")
    if not detection.get("recorded"):
        lines.append(f"  {DEFAULT_LABEL}")
    else:
        lines.append(
            f"  score={_number(detection.get('score'))}  "
            f"plafond={_number(detection.get('ceiling'))}  "
            f"policy_version={_text(detection.get('policy_version'))}  "
            f"source={_text(detection.get('source'))}"
        )
    lines.append("")

    lines.append("Circuit breaker / suspension")
    if not breaker.get("recorded"):
        lines.append(f"  {DEFAULT_LABEL}")
    else:
        lines.append(
            f"  état={_text(breaker.get('state'))}  "
            f"raison_code={_text(breaker.get('reason_code'))}  "
            f"raison={_text(breaker.get('reason'))}"
        )
        lines.append(
            f"  action_requise={_text(breaker.get('action_required'))}  "
            f"scope={_text(breaker.get('scope'))}  "
            f"sonde_en_cours={_yes_no(breaker.get('probe_in_flight'))}  "
            f"cooldown={_text(breaker.get('cooldown_remaining_seconds'))} s"
        )
    lines.append("")

    lines.append("Graphe")
    if not graph.get("recorded"):
        lines.append(f"  {DEFAULT_LABEL}")
    else:
        lines.append(
            f"  statut={_text(graph.get('status'))}  "
            f"version={_text(graph.get('graph_version'))}  "
            f"nœuds={_text(graph.get('nodes'))}  arêtes={_text(graph.get('edges'))}  "
            f"dégradé={_yes_no(graph.get('degraded'))}"
        )
        lines.append(
            f"  avertissements={_text(graph.get('warnings_count'))}  "
            f"incertitudes={_text(graph.get('uncertainties_count'))}  "
            f"corrélations_manquantes={_text(graph.get('missing_correlations_count'))}"
        )
    lines.append("")

    lines.append(
        f"Findings : total={_text(findings.get('total'))}  "
        f"confirmés={_text(findings.get('confirmed'))}"
    )
    if findings.get("by_status"):
        for status, count in sorted((findings.get("by_status") or {}).items()):
            lines.append(f"  - {status}: {count}")
    for item in findings.get("items") or []:
        evidence = item.get("evidence") or {}
        lines.append(
            f"    [{_text(item.get('severity'))}] {_text(item.get('name'))} — "
            f"{_text(item.get('status'))} (preuve rejouable="
            f"{_yes_no(evidence.get('replayable'))})"
        )
        if item.get("status_note"):
            lines.append(f"      note={_text(item.get('status_note'))}")
    lines.append(
        f"Heuristiques (non confirmées) : disponibles={_yes_no(heuristics.get('available'))}  "
        f"total={_text(heuristics.get('total'))}"
    )
    for item in heuristics.get("items") or []:
        lines.append(
            f"  - {_text(item.get('label'))} / {_text(item.get('status'))}: "
            f"{_text(item.get('kind'))} ({_text(item.get('file'))}) "
            f"= {_text(item.get('count'))}"
        )
    lines.append("")

    lines.append("File d'attente opérateur")
    queue = payload.get("queue") or []
    if not queue:
        lines.append("  (vide)")
    for row in queue:
        lines.append(
            f"  - {_text(row.get('queue_id'))} [{_text(row.get('kind'))}] "
            f"statut={_text(row.get('status'))} action={_text(row.get('action'))} "
            f"cible={_text(row.get('target'))}"
        )
        if row.get("reason") or row.get("reason_code"):
            lines.append(
                f"    raison={_text(row.get('reason'))} "
                f"code={_text(row.get('reason_code'))}"
            )
    lines.append("")

    lines.append("Rapports disponibles")
    reports = payload.get("reports") or []
    if not reports:
        lines.append("  (aucun)")
    for report in reports:
        lines.append(
            f"  - {_text(report.get('label'))} : {_text(report.get('name'))} "
            f"({_text(report.get('format'))})"
        )
    lines.append("")

    notifications = payload.get("notifications") or {}
    lines.append("Notifications")
    events = notifications.get("events") or []
    if not events:
        lines.append("  (aucune)")
    else:
        lines.append(
            f"  total={_text(notifications.get('count', len(events)))}  "
            f"non_acquittees={_text(notifications.get('unacked'))}"
        )
    for event in events:
        lines.append(
            f"  - [{_text(event.get('severity'))}] "
            f"{_text(event.get('event_type'))}: {_text(event.get('message'))} "
            f"(acquittée={_yes_no(event.get('acked'))}, "
            f"raison={_text(event.get('reason_code'))})"
        )
    lines.append("")

    lines.append("Actions récentes")
    recent = payload.get("recent_actions") or []
    if not recent:
        lines.append("  (aucune)")
    for action in recent:
        lines.append(
            f"  - {_text(action.get('action_id'))}: statut={_text(action.get('status'))} "
            f"résultat={_text(action.get('outcome'))} "
            f"durée_ms={_text(action.get('duration_ms'))}"
        )
        if action.get("reason") or action.get("error"):
            lines.append(
                f"    raison={_text(action.get('reason'))} "
                f"erreur={_text(action.get('error'))}"
            )
    lines.append("")

    lines.append(f"Intégrité : {_text(integrity.get('status'))}")
    for issue in integrity.get("issues") or []:
        lines.append(
            f"  - [{_text(issue.get('severity'))}] {_text(issue.get('source'))}: "
            f"{_text(issue.get('message'))}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pentx observe",
        description="Display or serve a read-only pentx mission observatory snapshot",
    )
    parser.add_argument(
        "--mission-dir",
        required=True,
        help="mission directory or output root containing mission/state.json",
    )
    parser.add_argument("--json", action="store_true", help="print the raw snapshot JSON")
    parser.add_argument(
        "--serve",
        action="store_true",
        help="serve the authenticated read-only loopback web console",
    )
    parser.add_argument("--bind", default="127.0.0.1", help="loopback bind address")
    parser.add_argument("--port", type=int, default=8766, help="web console port (default: 8766)")
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=120,
        help="web requests per minute per client (default: 120; 0 disables)",
    )
    parser.add_argument("--token-file", default=None, help="bearer token path (default: ~/.pentx/token)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.serve and args.json:
        parser.error("--json cannot be combined with --serve")
    try:
        snapshot = ObservationService(args.mission_dir).build_snapshot()
    except (ObservationError, OSError, ValueError) as exc:
        print(f"pentx observe: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(
            json.dumps(
                snapshot,
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
            )
        )
        return 0
    if not args.serve:
        print(render_snapshot(snapshot))
        return 0

    from observation_server import ObservationServer

    try:
        server = ObservationServer(
            args.mission_dir,
            bind=args.bind,
            port=args.port,
            rate_limit_per_minute=args.rate_limit,
            token_path=args.token_file,
        )
        server.start()
    except ApprovalAuthError as exc:
        print(f"pentx observe: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"pentx observe: {exc}", file=sys.stderr)
        return 1
    print(f"[observatory] listening on {server.url}", file=sys.stderr)
    print(
        f"[observatory] bearer token required (token file: {server.token_path})",
        file=sys.stderr,
    )
    try:
        server.wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
