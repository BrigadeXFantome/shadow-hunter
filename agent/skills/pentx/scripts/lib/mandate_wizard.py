#!/usr/bin/env python3
"""Interactive mandate questionnaire and non-interactive form builder.

The wizard collects the operator's authorization envelope in four phases:
objective and scope, constraints and budget, business context, then autonomy
and signature.  It never invents scope: at least one active, passive, or
ephemeral root is required.
"""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

from mandate import (
    DEFAULT_TTL_SECONDS,
    MandateMalformed,
    create_mandate,
    resolve_mandate_path,
    save_mandate,
)
from scope_resolver import ScopeResolutionError, ScopeRoot


class MandateWizardCancelled(ValueError):
    """Raised when the operator cancels the mandate questionnaire."""


def _split_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        items = [str(item).strip() for item in value]
    else:
        text = str(value).replace(";", ",").replace("\n", ",")
        items = [part.strip() for part in text.split(",")]
    return [item for item in items if item]


def parse_ttl(value: Any) -> float:
    """Parse a TTL such as ``8h``, ``30m``, ``3600`` into seconds."""

    if value is None or str(value).strip() == "":
        return float(DEFAULT_TTL_SECONDS)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
    else:
        text = str(value).strip().lower()
        try:
            seconds = float(text)
        except ValueError:
            unit = text[-1]
            amount_text = text[:-1]
            factors = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
            if unit not in factors:
                raise MandateMalformed(f"invalid TTL duration: {value!r}")
            try:
                amount = float(amount_text)
            except ValueError as exc:
                raise MandateMalformed(f"invalid TTL duration: {value!r}") from exc
            seconds = amount * factors[unit]
    if not math.isfinite(seconds) or seconds <= 0:
        raise MandateMalformed("TTL must be greater than zero")
    return seconds


def _parse_int(value: Any, label: str, minimum: int, maximum: Optional[int] = None) -> int:
    if isinstance(value, bool):
        raise MandateMalformed(f"{label} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise MandateMalformed(f"{label} must be an integer") from exc
    if number < minimum or (maximum is not None and number > maximum):
        if maximum is None:
            raise MandateMalformed(f"{label} must be >= {minimum}")
        raise MandateMalformed(f"{label} must be between {minimum} and {maximum}")
    return number


def _parse_bool(value: Any, default: bool = False) -> bool:
    if value is None or str(value).strip() == "":
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "y", "yes", "o", "oui", "true", "t"):
        return True
    if text in ("0", "n", "no", "non", "false", "f"):
        return False
    raise MandateMalformed(f"invalid boolean answer: {value!r}")


def _normalize_scope(answers: Mapping[str, Any]) -> List[Dict[str, Any]]:
    roots: List[Dict[str, Any]] = []
    seen: Dict[str, str] = {}
    groups = (
        ("active_roots", "active", False),
        ("passive_roots", "passive", False),
        ("ephemeral_roots", "active", True),
    )
    for key, mode, ephemeral in groups:
        for raw in _split_list(answers.get(key)):
            try:
                root = ScopeRoot.parse(
                    {"value": raw, "mode": mode, "ephemeral": ephemeral},
                    default_mode=mode,
                )
            except ScopeResolutionError as exc:
                raise MandateMalformed(str(exc)) from exc
            if root.value in seen:
                raise MandateMalformed(
                    f"scope root {root.value!r} is declared more than once "
                    f"({seen[root.value]} and {key})"
                )
            seen[root.value] = key
            roots.append(root.to_dict())
    if not roots:
        raise MandateMalformed(
            "at least one scope root is required (active, passive, or ephemeral)"
        )
    return roots


def _normalize_exclusions(answers: Mapping[str, Any]) -> List[Any]:
    exclusions: List[Any] = []
    seen = set()
    for raw in _split_list(answers.get("excluded_roots")):
        try:
            root = ScopeRoot.parse({"value": raw, "mode": "active"})
        except ScopeResolutionError as exc:
            raise MandateMalformed(str(exc)) from exc
        if root.value in seen:
            continue
        seen.add(root.value)
        exclusions.append(root.value)
    return exclusions


def normalize_answers(answers: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate questionnaire/form answers and map them to mandate fields."""

    if not isinstance(answers, Mapping):
        raise MandateMalformed("mandate answers must be an object")
    goal = str(answers.get("goal") or "RECON").strip().upper()
    if not goal:
        raise MandateMalformed("goal must not be empty")
    operator = str(answers.get("operator") or "operator").strip()
    if not operator:
        raise MandateMalformed("operator must not be empty")
    roots = _normalize_scope(answers)
    exclusions = _normalize_exclusions(answers)
    root_values = {str(item["value"]) for item in roots}
    conflict = sorted(root_values.intersection({str(item) for item in exclusions}))
    if conflict:
        raise MandateMalformed(
            f"scope exclusions overlap authorized roots: {conflict}"
        )
    max_tier = _parse_int(
        answers.get("max_tier", 2), "max_tier", 0, 3
    )
    requests = _parse_int(
        answers.get("requests", 200), "requests", 1
    )
    concurrency = _parse_int(
        answers.get("concurrency", 2), "concurrency", 1
    )
    raw_score = answers.get("detection_score_max", 0.8)
    if isinstance(raw_score, bool):
        raise MandateMalformed("detection_score_max must be a number in [0, 1]")
    try:
        detection_score_max = float(raw_score)
    except (TypeError, ValueError) as exc:
        raise MandateMalformed(
            "detection_score_max must be a number in [0, 1]"
        ) from exc
    if (
        not math.isfinite(detection_score_max)
        or detection_score_max < 0.0
        or detection_score_max > 1.0
    ):
        raise MandateMalformed("detection_score_max must be between 0 and 1")
    mode = str(answers.get("autonomy_mode") or "co_pilot").strip().lower()
    if mode in ("copilot", "co-pilot", "assisted", "assiste", "assisté"):
        mode = "co_pilot"
    if mode in ("autopilot", "auto-pilot", "full"):
        mode = "auto_pilot"
    if mode not in ("co_pilot", "auto_pilot"):
        raise MandateMalformed("autonomy mode must be co_pilot or auto_pilot")
    auto_approval = {
        "scope_extension_within_root": _parse_bool(
            answers.get("auto_scope_extension"), True
        ),
        "tier_escalation_within_max": _parse_bool(
            answers.get("auto_tier_escalation"), True
        ),
        "budget_adjustment_within_20_percent": _parse_bool(
            answers.get("auto_budget_adjustment"), True
        ),
    }
    critical = _split_list(answers.get("critical_services"))
    sensitive = _split_list(answers.get("sensitive_data"))
    notes = str(answers.get("notes") or "").strip()
    context: Dict[str, Any] = {}
    business: Dict[str, Any] = {}
    if critical:
        business["critical_services"] = critical
    if sensitive:
        business["sensitive_data"] = sensitive
    if business:
        context["business"] = business
    if notes:
        context["notes"] = notes
    ttl_seconds = parse_ttl(answers.get("ttl"))
    result: Dict[str, Any] = {
        "operator": operator,
        "goal": goal,
        "scope_roots": roots,
        "tier_limits": {"max_tier": max_tier},
        "budget": {
            "requests": requests,
            "concurrency": concurrency,
            "detection_score_max": detection_score_max,
        },
        "autonomy": {"mode": mode, "auto_approval": auto_approval},
        "ttl_seconds": ttl_seconds,
    }
    if exclusions:
        result["scope_exclusions"] = exclusions
    if context:
        result["context"] = context
    for key in ("mission_id", "mandate_id"):
        value = answers.get(key)
        if value:
            result[key] = str(value)
    return result


def default_policy_hash(gate_policy_path: Optional[Any] = None) -> str:
    from risk_engine import RiskManager
    from risk_gate import compute_policy_hash, load_gate_policy

    policy = load_gate_policy(gate_policy_path) if gate_policy_path else None
    return compute_policy_hash(policy, RiskManager())


def build_mandate_from_answers(
    answers: Mapping[str, Any],
    *,
    key_path: Optional[Any] = None,
    now: Optional[Any] = None,
    policy_hash: Optional[str] = None,
    gate_policy_path: Optional[Any] = None,
) -> Dict[str, Any]:
    """Build and sign a mandate from a validated answer mapping."""

    normalized = normalize_answers(answers)
    if not policy_hash:
        policy_hash = default_policy_hash(gate_policy_path)
    kwargs = dict(normalized)
    if normalized.get("context") and "context" in answers:
        kwargs["context"] = copy.deepcopy(normalized["context"])
    return create_mandate(
        key_path=key_path,
        policy_hash=policy_hash,
        now=now,
        **kwargs,
    )


def summarize_mandate(payload: Mapping[str, Any]) -> str:
    """Render the operator-facing mandate sheet before signing."""

    roots = payload.get("scope_roots", [])
    active = [r.get("value") for r in roots if r.get("mode") == "active" and not r.get("ephemeral")]
    passive = [r.get("value") for r in roots if r.get("mode") == "passive"]
    ephemeral = [r.get("value") for r in roots if r.get("ephemeral")]
    exclusions = payload.get("scope_exclusions", []) or []
    autonomy = payload.get("autonomy", {}) or {}
    lines = [
        "┌─ PENTX MANDATE — FICHE DE MANDAT ─────────────────────────────",
        f"│ Objectif        : {payload.get('goal', '')}",
        f"│ Opérateur       : {payload.get('operator', '')}",
        f"│ Périmètre actif : {', '.join(str(item) for item in active) or '-'}",
        f"│ Périmètre passif: {', '.join(str(item) for item in passive) or '-'}",
        f"│ Ephemeral       : {', '.join(str(item) for item in ephemeral) or '-'}",
        f"│ Exclusions      : {', '.join(str(item) for item in exclusions) or '-'}",
        f"│ Tier max        : T{payload.get('tier_limits', {}).get('max_tier')}",
        f"│ Budget          : {json.dumps(payload.get('budget', {}), sort_keys=True)}",
        f"│ Autonomie       : {autonomy.get('mode', 'co_pilot')}",
        f"│ Expiration      : {payload.get('expires_at', '')}",
        "└───────────────────────────────────────────────────────────────",
    ]
    return "\n".join(lines)


def _ask(
    prompt: str,
    default: Any = "",
    *,
    input_fn: Callable[[str], str],
    output: Callable[[str], Any],
) -> str:
    suffix = f" [{default}]" if default not in (None, "") else ""
    prompt_text = f"{prompt}{suffix}: "
    if input_fn is not input:
        output(prompt_text)
    try:
        answer = input_fn(prompt_text)
    except EOFError as exc:
        raise MandateWizardCancelled("mandate questionnaire cancelled") from exc
    if answer is None or str(answer).strip() == "":
        return str(default) if default is not None else ""
    return str(answer).strip()


def run_questionnaire(
    *,
    input_fn: Callable[[str], str] = input,
    output: Callable[[str], Any] = print,
    defaults: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Ask the four-phase operator questionnaire and return raw answers."""

    base = dict(defaults or {})
    output("PENTX MANDATE — PHASE 1/4 : OBJECTIF & PÉRIMÈTRE")
    answers: Dict[str, Any] = {
        "goal": _ask(
            "Objectif de la mission",
            base.get("goal", "RECON"),
            input_fn=input_fn,
            output=output,
        ),
        "operator": _ask(
            "Opérateur",
            base.get("operator", "operator"),
            input_fn=input_fn,
            output=output,
        ),
        "active_roots": _ask(
            "Racines actives (séparées par des virgules)",
            ",".join(base.get("active_roots", [])) if isinstance(base.get("active_roots"), (list, tuple)) else base.get("active_roots", ""),
            input_fn=input_fn,
            output=output,
        ),
        "passive_roots": _ask(
            "Racines passives (optionnel)",
            ",".join(base.get("passive_roots", [])) if isinstance(base.get("passive_roots"), (list, tuple)) else base.get("passive_roots", ""),
            input_fn=input_fn,
            output=output,
        ),
        "ephemeral_roots": _ask(
            "Racines ephemeral Tier 3 (optionnel)",
            ",".join(base.get("ephemeral_roots", [])) if isinstance(base.get("ephemeral_roots"), (list, tuple)) else base.get("ephemeral_roots", ""),
            input_fn=input_fn,
            output=output,
        ),
        "excluded_roots": _ask(
            "Exclusions (optionnel)",
            ",".join(base.get("excluded_roots", [])) if isinstance(base.get("excluded_roots"), (list, tuple)) else base.get("excluded_roots", ""),
            input_fn=input_fn,
            output=output,
        ),
    }
    output("PENTX MANDATE — PHASE 2/4 : CONTRAINTES & BUDGET")
    for key, label, default in (
        ("max_tier", "Tier maximum (0-3)", base.get("max_tier", 2)),
        ("requests", "Budget requêtes", base.get("requests", 200)),
        ("concurrency", "Concurrence max", base.get("concurrency", 2)),
        ("detection_score_max", "Score de détection max (0-1)", base.get("detection_score_max", 0.8)),
    ):
        answers[key] = _ask(label, default, input_fn=input_fn, output=output)
    output("PENTX MANDATE — PHASE 3/4 : CONTEXTE BUSINESS (optionnel)")
    for key, label in (
        ("critical_services", "Services critiques (virgules)"),
        ("sensitive_data", "Données sensibles (virgules)"),
        ("notes", "Notes / justification de l'objectif"),
    ):
        answers[key] = _ask(
            label,
            base.get(key, ""),
            input_fn=input_fn,
            output=output,
        )
    output("PENTX MANDATE — PHASE 4/4 : AUTONOMIE, EXPIRATION & SIGNATURE")
    answers["autonomy_mode"] = _ask(
        "Mode d'autonomie (co_pilot/auto_pilot)",
        base.get("autonomy_mode", "co_pilot"),
        input_fn=input_fn,
        output=output,
    )
    answers["auto_scope_extension"] = _ask(
        "Auto-approuver les extensions dans une racine existante ? (y/N)",
        "y" if base.get("auto_scope_extension", True) else "n",
        input_fn=input_fn,
        output=output,
    )
    answers["auto_tier_escalation"] = _ask(
        "Auto-approuver une escalade de tier sous le max autorisé ? (y/N)",
        "y" if base.get("auto_tier_escalation", True) else "n",
        input_fn=input_fn,
        output=output,
    )
    answers["auto_budget_adjustment"] = _ask(
        "Auto-approuver un ajustement de budget <= 20% ? (y/N)",
        "y" if base.get("auto_budget_adjustment", True) else "n",
        input_fn=input_fn,
        output=output,
    )
    answers["ttl"] = _ask(
        "Durée de validité (ex: 8h, 30m)",
        base.get("ttl", "8h"),
        input_fn=input_fn,
        output=output,
    )
    for key in ("mission_id", "mandate_id"):
        if base.get(key):
            answers[key] = base[key]
    return answers


def create_mandate_interactive(
    *,
    key_path: Optional[Any] = None,
    mandate_path: Optional[Any] = None,
    input_fn: Callable[[str], str] = input,
    output: Callable[[str], Any] = print,
    now: Optional[Any] = None,
    policy_hash: Optional[str] = None,
    gate_policy_path: Optional[Any] = None,
    defaults: Optional[Mapping[str, Any]] = None,
    confirm: bool = True,
) -> tuple[Dict[str, Any], Path]:
    """Run the questionnaire, show the mandate sheet, sign and save it."""

    answers = run_questionnaire(
        input_fn=input_fn,
        output=output,
        defaults=defaults,
    )
    normalized = normalize_answers(answers)
    preview = {
        "goal": normalized["goal"],
        "operator": normalized["operator"],
        "scope_roots": normalized["scope_roots"],
        "scope_exclusions": normalized.get("scope_exclusions", []),
        "tier_limits": normalized["tier_limits"],
        "budget": normalized["budget"],
        "autonomy": normalized["autonomy"],
        "expires_at": f"+{normalized['ttl_seconds']:.0f}s",
    }
    output(summarize_mandate(preview))
    if confirm:
        answer = _ask(
            "Signer et enregistrer ce mandat ? (y/N)",
            "y",
            input_fn=input_fn,
            output=output,
        )
        if not _parse_bool(answer, True):
            raise MandateWizardCancelled("mandate creation cancelled by operator")
    payload = build_mandate_from_answers(
        answers,
        key_path=key_path,
        now=now,
        policy_hash=policy_hash,
        gate_policy_path=gate_policy_path,
    )
    target = save_mandate(payload, resolve_mandate_path(mandate_path))
    output(f"Mandate created at {target}")
    output(f"mandate_id: {payload['mandate_id']}")
    output(f"mission_id: {payload['mission_id']}")
    output(f"expires_at: {payload['expires_at']}")
    return payload, target
