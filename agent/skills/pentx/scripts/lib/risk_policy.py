#!/usr/bin/env python3
"""Risk policy enums and machine-readable loader for the pentx risk engine."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple


class Tier(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"
    CATASTROPHIC = "Catastrophic"


class GateMode(str, Enum):
    EXECUTE = "execute"
    EXECUTE_LOG = "execute_with_log"
    HALT_APPROVAL = "halt_approval"
    HALT_REVIEW = "halt_review"


class ActionType(str, Enum):
    PASSIVE = "PASSIVE"
    SCAN = "SCAN"
    PROBE = "PROBE"
    VALIDATE = "VALIDATE"
    EXPLOIT_SQLI = "EXPLOIT_SQLI"
    EXPLOIT_XSS = "EXPLOIT_XSS"
    EXPLOIT_SSRF = "EXPLOIT_SSRF"
    EXPLOIT_LFI = "EXPLOIT_LFI"
    EXPLOIT_RCE = "EXPLOIT_RCE"
    EXPLOIT_OTHER = "EXPLOIT_OTHER"
    CRED_BRUTE = "CRED_BRUTE"
    SESSION_HIJACK = "SESSION_HIJACK"
    LATERAL = "LATERAL"
    CRED_HARVEST = "CRED_HARVEST"
    CONFIG_CHANGE = "CONFIG_CHANGE"
    DATA_ACCESS = "DATA_ACCESS"
    PERSISTENCE = "PERSISTENCE"
    TAKEOVER = "TAKEOVER"
    DOS = "DOS"
    DATA_DESTRUCTION = "DATA_DESTRUCTION"
    SUPPLY_CHAIN = "SUPPLY_CHAIN"


class GoalType(str, Enum):
    RECON = "RECON"
    FOOTHOLD = "FOOTHOLD"
    PRIV_ESC = "PRIV_ESC"
    LATERAL = "LATERAL"
    DATA_READ = "DATA_READ"
    DATA_EXFIL = "DATA_EXFIL"
    PERSISTENCE = "PERSISTENCE"
    IMPACT = "IMPACT"


TIER_ORDER = {
    Tier.LOW: 1,
    Tier.MEDIUM: 2,
    Tier.HIGH: 3,
    Tier.CRITICAL: 4,
    Tier.CATASTROPHIC: 5,
}


def strictest_tier(*tiers: Tier) -> Tier:
    return max(tiers, key=TIER_ORDER.__getitem__)


def weakest_tier(*tiers: Tier) -> Tier:
    return min(tiers, key=TIER_ORDER.__getitem__)


def tier_from_score(score: float, thresholds: Tuple[float, float, float, float]) -> Tier:
    low, medium, high, catastrophic = thresholds
    if score < low:
        return Tier.LOW
    if score < medium:
        return Tier.MEDIUM
    if score < high:
        return Tier.HIGH
    if score < catastrophic:
        return Tier.CRITICAL
    return Tier.CATASTROPHIC


def gate_mode_for_tier(tier: Tier) -> GateMode:
    if tier in (Tier.LOW, Tier.MEDIUM):
        return GateMode.EXECUTE
    if tier == Tier.HIGH:
        return GateMode.EXECUTE_LOG
    if tier == Tier.CRITICAL:
        return GateMode.HALT_APPROVAL
    return GateMode.HALT_REVIEW


DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "risk_policy.json"


@dataclass(frozen=True)
class RiskPolicy:
    version: str
    scoring_mode: str
    weights: Mapping[str, float]
    thresholds: Tuple[float, float, float, float]
    lambda_weight: float
    gamma: float
    confidence: Mapping[str, float]
    goal_types: Tuple[str, ...]
    action_types: Tuple[str, ...]
    action_scores: Mapping[str, Mapping[str, float]]
    k: Mapping[str, float]
    p_effect: Mapping[str, float]
    s_default: Mapping[str, float]
    regime_floor: Mapping[str, Tier]
    deny_actions: frozenset

    def score(self, action: str, goal: str) -> float:
        return float(self.action_scores[action][goal])

    def floor_for(self, action: str) -> float:
        return float(self.lambda_weight) * float(self.k[action])


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _number(value: Any, name: str, minimum: float = 0.0, maximum: float = 10.0) -> float:
    _require(isinstance(value, (int, float)), f"{name} must be numeric")
    number = float(value)
    _require(minimum <= number <= maximum, f"{name} must be within [{minimum}, {maximum}]")
    return number


def _validate_raw(raw: Dict[str, Any]) -> None:
    _require(isinstance(raw, dict), "policy must be a JSON object")
    for key in (
        "version", "weights", "thresholds", "lambda", "confidence",
        "goal_types", "action_types", "action_scores", "k", "p_effect",
        "s_default", "regime_floor", "deny_actions",
    ):
        _require(key in raw, f"missing policy key: {key}")

    weights = raw["weights"]
    _require(isinstance(weights, dict), "weights must be an object")
    _require(set(weights) == {"v", "i", "s"}, "weights must define v, i, s")
    for key in ("v", "i", "s"):
        _number(weights[key], f"weights.{key}", 0.0, 1.0)
    _require(abs(sum(float(weights[k]) for k in ("v", "i", "s")) - 1.0) < 1e-6,
             "weights.v + weights.i + weights.s must equal 1.0")

    thresholds = raw["thresholds"]
    _require(isinstance(thresholds, dict), "thresholds must be an object")
    for key in ("low", "medium", "high", "catastrophic"):
        _require(key in thresholds, f"missing threshold: {key}")
        _number(thresholds[key], f"thresholds.{key}", 0.0, 10.0)
    ordered = [float(thresholds[k]) for k in ("low", "medium", "high", "catastrophic")]
    _require(ordered == sorted(ordered), "thresholds must be strictly increasing")
    _require(len(set(ordered)) == 4, "thresholds must be distinct")

    _number(raw["lambda"], "lambda", 0.0, 1.0)
    _number(raw.get("gamma", 0.75), "gamma", 0.000001, 1.0)

    confidence = raw["confidence"]
    _require(isinstance(confidence, dict), "confidence must be an object")
    for key, value in confidence.items():
        _number(value, f"confidence.{key}", 0.0, 1.0)

    goals = raw["goal_types"]
    actions = raw["action_types"]
    _require(isinstance(goals, list) and goals, "goal_types must be a non-empty list")
    _require(isinstance(actions, list) and actions, "action_types must be a non-empty list")
    _require(len(set(goals)) == len(goals), "goal_types must be unique")
    _require(len(set(actions)) == len(actions), "action_types must be unique")
    _require(all(isinstance(g, str) and g for g in goals), "goal_types must be strings")
    _require(all(isinstance(a, str) and a for a in actions), "action_types must be strings")

    scores = raw["action_scores"]
    _require(isinstance(scores, dict), "action_scores must be an object")
    _require(set(scores) == set(actions), "action_scores must cover every action type")
    for action, row in scores.items():
        _require(isinstance(row, list), f"action_scores.{action} must be a list")
        _require(len(row) == len(goals), f"action_scores.{action} must have {len(goals)} values")
        for index, value in enumerate(row):
            _number(value, f"action_scores.{action}[{index}]", 0.0, 1.0)

    for table in ("k", "p_effect"):
        values = raw[table]
        _require(isinstance(values, dict), f"{table} must be an object")
        _require(set(values) == set(actions), f"{table} must cover every action type")
        for action, value in values.items():
            _number(value, f"{table}.{action}", 0.0, 1.0)

    s_values = raw["s_default"]
    _require(isinstance(s_values, dict), "s_default must be an object")
    _require(set(s_values) == set(actions), "s_default must cover every action type")
    for action, value in s_values.items():
        _number(value, f"s_default.{action}", 0.0, 10.0)

    floors = raw["regime_floor"]
    _require(isinstance(floors, dict), "regime_floor must be an object")
    valid_tiers = {tier.value for tier in Tier}
    for action, tier in floors.items():
        _require(action in actions, f"regime_floor has unknown action: {action}")
        _require(tier in valid_tiers, f"regime_floor.{action} has invalid tier: {tier}")

    denied = raw["deny_actions"]
    _require(isinstance(denied, list), "deny_actions must be a list")
    for action in denied:
        _require(action in actions, f"deny_actions has unknown action: {action}")


def load_policy(path: Optional[str] = None) -> RiskPolicy:
    policy_path = Path(path or os.environ.get("PENTX_RISK_POLICY") or DEFAULT_POLICY_PATH)
    if not policy_path.exists():
        raise FileNotFoundError(f"risk policy not found: {policy_path}")
    with policy_path.open() as handle:
        raw = json.load(handle)
    _validate_raw(raw)

    goals = tuple(raw["goal_types"])
    actions = tuple(raw["action_types"])
    scores = {
        action: {goal: float(value) for goal, value in zip(goals, raw["action_scores"][action])}
        for action in actions
    }
    thresholds = (
        float(raw["thresholds"]["low"]),
        float(raw["thresholds"]["medium"]),
        float(raw["thresholds"]["high"]),
        float(raw["thresholds"]["catastrophic"]),
    )
    regime_floor = {action: Tier(tier) for action, tier in raw["regime_floor"].items()}
    return RiskPolicy(
        version=str(raw["version"]),
        scoring_mode=str(raw.get("scoring_mode", "action_centric_mvp")),
        weights={key: float(raw["weights"][key]) for key in ("v", "i", "s")},
        thresholds=thresholds,
        lambda_weight=float(raw["lambda"]),
        gamma=float(raw.get("gamma", 0.75)),
        confidence={key: float(value) for key, value in raw["confidence"].items()},
        goal_types=goals,
        action_types=actions,
        action_scores=scores,
        k={action: float(raw["k"][action]) for action in actions},
        p_effect={action: float(raw["p_effect"][action]) for action in actions},
        s_default={action: float(raw["s_default"][action]) for action in actions},
        regime_floor=regime_floor,
        deny_actions=frozenset(raw["deny_actions"]),
    )
