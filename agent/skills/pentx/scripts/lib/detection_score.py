#!/usr/bin/env python3
"""Versioned, bounded detection score derived from target resistance signals."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Tuple

DETECTION_SCHEMA_VERSION = 1
DETECTION_POLICY_VERSION = "1.0"
DETECTION_SIGNAL_KEYS = (
    "rate_limit_429",
    "forbidden_403",
    "unavailable_503",
    "waf_challenge",
    "latency_shift",
    "connection_reset",
)
DEFAULT_WEIGHTS = {
    "rate_limit_429": 0.50,
    "forbidden_403": 0.30,
    "unavailable_503": 0.45,
    "waf_challenge": 0.50,
    "latency_shift": 0.25,
    "connection_reset": 0.20,
}
DEFAULT_LATENCY_THRESHOLD_MS = 5000.0
DEFAULT_DECAY_PER_SUCCESS = 0.05
DEFAULT_STABILITY_SUCCESSES = 5
DEFAULT_RECOVERY_SCORE_THRESHOLD = 0.20
_RESET_MARKERS = (
    "connection reset",
    "connection aborted",
    "reset by peer",
    "econnreset",
    "broken pipe",
    "connection closed",
)
_POLICY_KEYS = frozenset(
    {
        "version",
        "weights",
        "latency_threshold_ms",
        "decay_per_success",
        "stability_successes",
        "recovery_score_threshold",
    }
)


class DetectionScoreError(ValueError):
    """Base error for invalid detection score policy, input, or state."""


class DetectionConfigError(DetectionScoreError):
    pass


class DetectionSignalError(DetectionScoreError):
    pass


def is_connection_reset_error(error: Any) -> bool:
    if not isinstance(error, str) or not error:
        return False
    lowered = error.lower()
    return any(marker in lowered for marker in _RESET_MARKERS)


def _number(
    value: Any,
    name: str,
    *,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DetectionConfigError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise DetectionConfigError(f"{name} must be finite")
    if minimum is not None and number < minimum:
        raise DetectionConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise DetectionConfigError(f"{name} must be <= {maximum}")
    return number


@dataclass(frozen=True)
class DetectionPolicy:
    version: str = DETECTION_POLICY_VERSION
    weights: Mapping[str, float] = field(
        default_factory=lambda: MappingProxyType(dict(DEFAULT_WEIGHTS))
    )
    latency_threshold_ms: float = DEFAULT_LATENCY_THRESHOLD_MS
    decay_per_success: float = DEFAULT_DECAY_PER_SUCCESS
    stability_successes: int = DEFAULT_STABILITY_SUCCESSES
    recovery_score_threshold: float = DEFAULT_RECOVERY_SCORE_THRESHOLD

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise DetectionConfigError("detection policy version must be non-empty")
        version = self.version.strip()
        if len(version) > 64:
            raise DetectionConfigError(
                "detection policy version must be at most 64 characters"
            )
        if not isinstance(self.weights, Mapping):
            raise DetectionConfigError("detection weights must be an object")
        unknown = sorted(str(key) for key in set(self.weights) - set(DETECTION_SIGNAL_KEYS))
        if unknown:
            raise DetectionConfigError(
                f"detection weights contain unknown signals: {unknown}"
            )
        missing = sorted(set(DETECTION_SIGNAL_KEYS) - set(self.weights))
        if missing:
            raise DetectionConfigError(
                f"detection weights missing signals: {missing}"
            )
        weights: Dict[str, float] = {}
        for key in DETECTION_SIGNAL_KEYS:
            weights[key] = _number(
                self.weights[key],
                f"weights.{key}",
                minimum=0.0,
                maximum=1.0,
            )
        if sum(weights.values()) <= 0.0:
            raise DetectionConfigError(
                "detection weights must assign positive weight to at least one signal"
            )
        latency = _number(
            self.latency_threshold_ms,
            "latency_threshold_ms",
            minimum=0.0,
        )
        if latency <= 0.0:
            raise DetectionConfigError("latency_threshold_ms must be > 0")
        decay = _number(
            self.decay_per_success,
            "decay_per_success",
            minimum=0.0,
            maximum=1.0,
        )
        stability = self.stability_successes
        if isinstance(stability, bool) or not isinstance(stability, int):
            raise DetectionConfigError("stability_successes must be an integer")
        if stability < 1:
            raise DetectionConfigError("stability_successes must be >= 1")
        recovery = _number(
            self.recovery_score_threshold,
            "recovery_score_threshold",
            minimum=0.0,
            maximum=1.0,
        )
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "weights", MappingProxyType(weights))
        object.__setattr__(self, "latency_threshold_ms", latency)
        object.__setattr__(self, "decay_per_success", decay)
        object.__setattr__(self, "stability_successes", stability)
        object.__setattr__(self, "recovery_score_threshold", recovery)

    @classmethod
    def from_mapping(cls, value: Any) -> "DetectionPolicy":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise DetectionConfigError("detection policy must be an object")
        unknown = sorted(str(key) for key in set(value) - _POLICY_KEYS)
        if unknown:
            raise DetectionConfigError(
                f"detection policy has unknown keys: {unknown}"
            )
        weights = value.get("weights", DEFAULT_WEIGHTS)
        return cls(
            version=value.get("version", DETECTION_POLICY_VERSION),
            weights=dict(weights) if isinstance(weights, Mapping) else weights,
            latency_threshold_ms=value.get(
                "latency_threshold_ms", DEFAULT_LATENCY_THRESHOLD_MS
            ),
            decay_per_success=value.get(
                "decay_per_success", DEFAULT_DECAY_PER_SUCCESS
            ),
            stability_successes=value.get(
                "stability_successes", DEFAULT_STABILITY_SUCCESSES
            ),
            recovery_score_threshold=value.get(
                "recovery_score_threshold", DEFAULT_RECOVERY_SCORE_THRESHOLD
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "weights": {
                key: float(self.weights[key]) for key in DETECTION_SIGNAL_KEYS
            },
            "latency_threshold_ms": self.latency_threshold_ms,
            "decay_per_success": self.decay_per_success,
            "stability_successes": self.stability_successes,
            "recovery_score_threshold": self.recovery_score_threshold,
        }


def _validate_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise DetectionSignalError(f"{name} must be a boolean")
    return value


@dataclass(frozen=True)
class DetectionSignal:
    success: bool = False
    status_code: Optional[int] = None
    waf_challenge: bool = False
    latency_ms: Optional[float] = None
    connection_reset: bool = False
    error: Optional[str] = None

    def __post_init__(self) -> None:
        _validate_bool(self.success, "success")
        _validate_bool(self.waf_challenge, "waf_challenge")
        _validate_bool(self.connection_reset, "connection_reset")
        if self.status_code is not None:
            if isinstance(self.status_code, bool) or not isinstance(
                self.status_code, int
            ):
                raise DetectionSignalError("status_code must be an integer or null")
            if self.status_code != 0 and not 100 <= self.status_code <= 599:
                raise DetectionSignalError(
                    "status_code must be 0 or between 100 and 599"
                )
        if self.latency_ms is not None:
            try:
                latency = _number(
                    self.latency_ms,
                    "latency_ms",
                    minimum=0.0,
                )
            except DetectionConfigError as exc:
                raise DetectionSignalError(str(exc)) from exc
            object.__setattr__(self, "latency_ms", latency)
        if self.error is not None and not isinstance(self.error, str):
            raise DetectionSignalError("error must be a string or null")

    @property
    def inferred_connection_reset(self) -> bool:
        return bool(
            self.connection_reset or is_connection_reset_error(self.error)
        )

    def active_signals(self, policy: DetectionPolicy) -> Tuple[str, ...]:
        signals = []
        if self.status_code == 429:
            signals.append("rate_limit_429")
        elif self.status_code == 403:
            signals.append("forbidden_403")
        elif self.status_code == 503:
            signals.append("unavailable_503")
        if self.waf_challenge:
            signals.append("waf_challenge")
        if (
            self.latency_ms is not None
            and self.latency_ms >= policy.latency_threshold_ms
        ):
            signals.append("latency_shift")
        if self.inferred_connection_reset:
            signals.append("connection_reset")
        return tuple(signals)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "status_code": self.status_code,
            "waf_challenge": self.waf_challenge,
            "latency_ms": (
                round(self.latency_ms, 3)
                if self.latency_ms is not None
                else None
            ),
            "connection_reset": self.inferred_connection_reset,
            "error": self.error,
        }


@dataclass(frozen=True)
class DetectionUpdate:
    previous_score: float
    score: float
    signals: Tuple[str, ...]
    resistance: bool
    increased: bool
    decayed: bool
    stable_successes: int
    stable: bool
    policy_version: str
    schema_version: int = DETECTION_SCHEMA_VERSION

    @property
    def can_increase_rate(self) -> bool:
        return bool(self.stable and not self.resistance)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "previous_score": round(self.previous_score, 4),
            "score": round(self.score, 4),
            "signals": list(self.signals),
            "resistance": self.resistance,
            "increased": self.increased,
            "decayed": self.decayed,
            "stable_successes": self.stable_successes,
            "stable": self.stable,
            "can_increase_rate": self.can_increase_rate,
            "policy_version": self.policy_version,
        }

    def to_graph_signal(
        self,
        *,
        action: str,
        target: str,
        branch_id: str = "main",
        epoch: int = 0,
        mission_id: str = "",
    ) -> Dict[str, Any]:
        """Return the AssetGraph `budget_signal` payload for S4a publishing."""

        return {
            "type": "budget_signal",
            "payload": {
                "action": str(action or ""),
                "target": str(target or ""),
                "branch_id": str(branch_id or "main"),
                "mission_id": str(mission_id or ""),
                "epoch": int(epoch),
                "schema_version": self.schema_version,
                "policy_version": self.policy_version,
                "detection_score": round(self.score, 4),
                "previous_score": round(self.previous_score, 4),
                "signals": list(self.signals),
                "resistance": self.resistance,
                "stable": self.stable,
            },
        }


def signal_from_feedback(feedback: Any) -> DetectionSignal:
    """Convert a gate execution feedback object into a strict signal."""

    success = getattr(feedback, "success", False)
    status_code = getattr(feedback, "status_code", None)
    waf_challenge = bool(
        getattr(feedback, "waf_challenge", False)
        or getattr(feedback, "waf_detected", False)
    )
    latency_ms = getattr(feedback, "latency_ms", None)
    connection_reset = getattr(feedback, "connection_reset", False)
    error = getattr(feedback, "error", None)
    return DetectionSignal(
        success=bool(success),
        status_code=status_code,
        waf_challenge=waf_challenge,
        latency_ms=latency_ms,
        connection_reset=bool(connection_reset),
        error=error,
    )


class DetectionScore:
    """Determine a bounded resistance score and stable recovery state."""

    def __init__(
        self,
        policy: Optional[DetectionPolicy] = None,
        *,
        score: float = 0.0,
        stable_successes: int = 0,
    ) -> None:
        if policy is not None and not isinstance(policy, DetectionPolicy):
            policy = DetectionPolicy.from_mapping(policy)
        self.policy = policy or DetectionPolicy()
        self._score = self._validate_score(score)
        self._stable_successes = self._validate_streak(stable_successes)

    @staticmethod
    def _validate_score(value: Any) -> float:
        if isinstance(value, bool):
            raise DetectionScoreError("detection score must be between 0 and 1")
        if not isinstance(value, (int, float)):
            raise DetectionScoreError("detection score must be a number")
        number = float(value)
        if not math.isfinite(number) or number < 0.0 or number > 1.0:
            raise DetectionScoreError("detection score must be between 0 and 1")
        return number

    @staticmethod
    def _validate_streak(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise DetectionScoreError("stable_successes must be an integer")
        if value < 0:
            raise DetectionScoreError("stable_successes must be >= 0")
        return value

    @property
    def score(self) -> float:
        return self._score

    @property
    def stable_successes(self) -> int:
        return self._stable_successes

    def status(self) -> Dict[str, Any]:
        return {
            "schema_version": DETECTION_SCHEMA_VERSION,
            "policy_version": self.policy.version,
            "weights": dict(self.policy.weights),
            "score": round(self._score, 4),
            "stable_successes": self._stable_successes,
            "stability_successes": self.policy.stability_successes,
            "recovery_score_threshold": self.policy.recovery_score_threshold,
        }

    def reset(self, *, score: float = 0.0) -> None:
        self._score = self._validate_score(score)
        self._stable_successes = 0

    def observe(self, signal: Any) -> DetectionUpdate:
        if not isinstance(signal, DetectionSignal):
            if isinstance(signal, Mapping):
                try:
                    signal = DetectionSignal(**dict(signal))
                except DetectionSignalError:
                    raise
                except TypeError as exc:
                    raise DetectionSignalError(str(exc)) from exc
            else:
                raise DetectionSignalError(
                    "signal must be a DetectionSignal or mapping"
                )
        previous = self._score
        active = signal.active_signals(self.policy)
        if active:
            increment = sum(float(self.policy.weights[key]) for key in active)
            self._score = min(1.0, previous + increment)
            self._stable_successes = 0
            return DetectionUpdate(
                previous_score=previous,
                score=self._score,
                signals=active,
                resistance=True,
                increased=self._score > previous,
                decayed=False,
                stable_successes=0,
                stable=False,
                policy_version=self.policy.version,
            )
        if signal.success:
            self._score = max(0.0, previous - self.policy.decay_per_success)
            self._stable_successes += 1
            stable = (
                self._stable_successes >= self.policy.stability_successes
                and self._score <= self.policy.recovery_score_threshold
            )
            return DetectionUpdate(
                previous_score=previous,
                score=self._score,
                signals=(),
                resistance=False,
                increased=False,
                decayed=self._score < previous,
                stable_successes=self._stable_successes,
                stable=stable,
                policy_version=self.policy.version,
            )
        self._stable_successes = 0
        return DetectionUpdate(
            previous_score=previous,
            score=previous,
            signals=(),
            resistance=False,
            increased=False,
            decayed=False,
            stable_successes=0,
            stable=False,
            policy_version=self.policy.version,
        )

    def acknowledge_increase(self) -> None:
        self._stable_successes = 0
