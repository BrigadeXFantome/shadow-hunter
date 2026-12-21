#!/usr/bin/env python3
"""Authoritative destruction profiles for pentx actions.

This module owns the static authorization tier, reversibility, blast radius
and compensation requirements of every action.  It deliberately has no
dependency on the risk engine, planner, gate or reporting layers.
"""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple


SCHEMA_VERSION = 1
DEFAULT_POLICY_VERSION = "0.1.0"
DEFAULT_POLICY_PATH = (
    Path(__file__).resolve().parents[2] / "config" / "destruction_policy.json"
)
BLAST_RADIUS_VALUES = ("none", "single_target", "target_set", "global")
_ACTION_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_THEME_RE = re.compile(r"^(?:\*|[a-z0-9][a-z0-9._-]*)$")
DEFAULT_WINDOW_LIMITS_DATA: Dict[str, Any] = {
    "max_ttl_seconds": 900,
    "max_targets": 16,
    "max_actions": 8,
    "max_uses": 1,
    "allowed_themes": ["authorized-lab-validation"],
}


class DestructionPolicyError(ValueError):
    """Base error for invalid, missing or unknown destruction policy data."""


class DestructionPolicyLoadError(DestructionPolicyError):
    """Raised when the policy file cannot be decoded safely."""


class DestructionPolicyValidationError(DestructionPolicyError):
    """Raised when a profile or policy document violates its invariants."""


class UnknownActionProfileError(DestructionPolicyError):
    """Raised when no destruction profile exists for an action."""


UnknownActionError = UnknownActionProfileError


def _require_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise DestructionPolicyValidationError(f"{name} must be a boolean")
    return value


def _require_int(value: Any, name: str, minimum: int, maximum: Optional[int] = None) -> int:
    if type(value) is not int:
        raise DestructionPolicyValidationError(f"{name} must be an integer")
    if value < minimum:
        raise DestructionPolicyValidationError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise DestructionPolicyValidationError(f"{name} must be <= {maximum}")
    return value


def _validate_action_id(value: Any, name: str = "action_id") -> str:
    if not isinstance(value, str) or not _ACTION_ID_RE.match(value):
        raise DestructionPolicyValidationError(
            f"{name} must be a canonical uppercase action identifier"
        )
    return value


def _validate_themes(value: Any) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise DestructionPolicyValidationError(
            "allowed_themes must be a non-empty list of theme names"
        )
    if not value:
        raise DestructionPolicyValidationError("allowed_themes must not be empty")
    themes: list[str] = []
    for index, raw in enumerate(value):
        if not isinstance(raw, str) or not _THEME_RE.match(raw):
            raise DestructionPolicyValidationError(
                f"allowed_themes[{index}] is not a valid theme"
            )
        if raw in themes:
            raise DestructionPolicyValidationError(
                f"allowed_themes contains duplicate theme: {raw}"
            )
        themes.append(raw)
    return tuple(themes)


@dataclass(frozen=True)
class ActionProfile:
    action_id: str
    version: int
    authorization_tier: int
    reversible: bool
    destructive: bool
    blast_radius: str
    compensation_required: bool
    compensation_available: bool
    allowed_themes: Tuple[str, ...]
    notes: str = ""

    def __post_init__(self) -> None:
        action_id = _validate_action_id(self.action_id)
        version = _require_int(self.version, "version", 1)
        tier = _require_int(self.authorization_tier, "authorization_tier", 0, 3)
        reversible = _require_bool(self.reversible, "reversible")
        destructive = _require_bool(self.destructive, "destructive")
        if not isinstance(self.blast_radius, str) or self.blast_radius not in BLAST_RADIUS_VALUES:
            raise DestructionPolicyValidationError(
                f"blast_radius must be one of {', '.join(BLAST_RADIUS_VALUES)}"
            )
        compensation_required = _require_bool(
            self.compensation_required, "compensation_required"
        )
        compensation_available = _require_bool(
            self.compensation_available, "compensation_available"
        )
        themes = _validate_themes(self.allowed_themes)
        if not isinstance(self.notes, str):
            raise DestructionPolicyValidationError("notes must be a string")

        if destructive and tier < 3:
            raise DestructionPolicyValidationError(
                "destructive actions require authorization_tier 3"
            )
        if not reversible and tier < 3:
            raise DestructionPolicyValidationError(
                "irreversible actions require authorization_tier 3"
            )
        if tier == 3 and not (destructive or not reversible):
            raise DestructionPolicyValidationError(
                "authorization_tier 3 must be destructive or irreversible"
            )
        if tier < 2 and compensation_required:
            raise DestructionPolicyValidationError(
                "compensation is only required for authorization_tier 2 or 3"
            )
        if tier >= 2 and not compensation_required:
            raise DestructionPolicyValidationError(
                "authorization_tier 2 and 3 require compensation_required"
            )
        if tier == 2 and not compensation_available:
            raise DestructionPolicyValidationError(
                "authorization_tier 2 requires compensation_available"
            )
        if tier < 2 and compensation_available:
            raise DestructionPolicyValidationError(
                "compensation_available requires authorization_tier 2 or 3"
            )
        if tier == 0 and self.blast_radius != "none":
            raise DestructionPolicyValidationError(
                "authorization_tier 0 requires blast_radius none"
            )
        if tier > 0 and self.blast_radius == "none":
            raise DestructionPolicyValidationError(
                "authorization_tier above 0 requires a non-empty blast_radius"
            )

        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "authorization_tier", tier)
        object.__setattr__(self, "reversible", reversible)
        object.__setattr__(self, "destructive", destructive)
        object.__setattr__(self, "compensation_required", compensation_required)
        object.__setattr__(self, "compensation_available", compensation_available)
        object.__setattr__(self, "allowed_themes", themes)

    @classmethod
    def from_mapping(cls, raw: Any) -> "ActionProfile":
        if not isinstance(raw, Mapping):
            raise DestructionPolicyValidationError("action profile must be an object")
        required = {
            "action_id",
            "version",
            "authorization_tier",
            "reversible",
            "destructive",
            "blast_radius",
            "compensation_required",
            "compensation_available",
            "allowed_themes",
        }
        allowed = required | {"notes"}
        unknown = sorted(str(key) for key in set(raw) - allowed)
        if unknown:
            raise DestructionPolicyValidationError(
                f"unknown action profile field: {unknown[0]}"
            )
        missing = sorted(required - set(raw))
        if missing:
            raise DestructionPolicyValidationError(
                f"missing action profile field: {missing[0]}"
            )
        return cls(
            action_id=raw["action_id"],
            version=raw["version"],
            authorization_tier=raw["authorization_tier"],
            reversible=raw["reversible"],
            destructive=raw["destructive"],
            blast_radius=raw["blast_radius"],
            compensation_required=raw["compensation_required"],
            compensation_available=raw["compensation_available"],
            allowed_themes=raw["allowed_themes"],
            notes=raw.get("notes", ""),
        )

    @property
    def tier(self) -> int:
        return int(self.authorization_tier)

    def allows_theme(self, theme: Any) -> bool:
        name = str(theme or "").strip()
        return bool(name) and ("*" in self.allowed_themes or name in self.allowed_themes)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": str(self.action_id),
            "version": int(self.version),
            "authorization_tier": int(self.authorization_tier),
            "reversible": bool(self.reversible),
            "destructive": bool(self.destructive),
            "blast_radius": str(self.blast_radius),
            "compensation_required": bool(self.compensation_required),
            "compensation_available": bool(self.compensation_available),
            "allowed_themes": list(self.allowed_themes),
            "notes": str(self.notes),
        }


@dataclass(frozen=True)
class WindowLimits:
    """Validated upper bounds applied to signed destructive windows."""

    max_ttl_seconds: float
    max_targets: int
    max_actions: int
    max_uses: int
    allowed_themes: Tuple[str, ...]

    def __post_init__(self) -> None:
        ttl = self.max_ttl_seconds
        if (
            isinstance(ttl, bool)
            or not isinstance(ttl, (int, float))
            or not math.isfinite(float(ttl))
            or float(ttl) <= 0.0
        ):
            raise DestructionPolicyValidationError(
                "window_limits.max_ttl_seconds must be a positive number"
            )
        max_targets = _require_int(
            self.max_targets, "window_limits.max_targets", 1
        )
        max_actions = _require_int(
            self.max_actions, "window_limits.max_actions", 1
        )
        max_uses = _require_int(self.max_uses, "window_limits.max_uses", 1)
        raw_themes = self.allowed_themes
        if isinstance(raw_themes, (str, bytes)) or not isinstance(
            raw_themes, (list, tuple)
        ):
            raise DestructionPolicyValidationError(
                "window_limits.allowed_themes must be a non-empty list"
            )
        if not raw_themes:
            raise DestructionPolicyValidationError(
                "window_limits.allowed_themes must not be empty"
            )
        themes: list[str] = []
        for index, raw in enumerate(raw_themes):
            if (
                not isinstance(raw, str)
                or raw == "*"
                or not _THEME_RE.match(raw)
            ):
                raise DestructionPolicyValidationError(
                    f"window_limits.allowed_themes[{index}] is not a valid explicit theme"
                )
            if raw in themes:
                raise DestructionPolicyValidationError(
                    "window_limits.allowed_themes contains a duplicate theme"
                )
            themes.append(raw)
        object.__setattr__(
            self, "max_ttl_seconds", float(ttl)
        )
        object.__setattr__(self, "max_targets", max_targets)
        object.__setattr__(self, "max_actions", max_actions)
        object.__setattr__(self, "max_uses", max_uses)
        object.__setattr__(self, "allowed_themes", tuple(themes))

    @classmethod
    def from_mapping(cls, raw: Any) -> "WindowLimits":
        if not isinstance(raw, Mapping):
            raise DestructionPolicyValidationError(
                "window_limits must be an object"
            )
        required = set(DEFAULT_WINDOW_LIMITS_DATA)
        unknown = sorted(str(key) for key in set(raw) - required)
        if unknown:
            raise DestructionPolicyValidationError(
                f"unknown window_limits field: {unknown[0]}"
            )
        missing = sorted(required - set(raw))
        if missing:
            raise DestructionPolicyValidationError(
                f"missing window_limits field: {missing[0]}"
            )
        return cls(
            max_ttl_seconds=raw["max_ttl_seconds"],
            max_targets=raw["max_targets"],
            max_actions=raw["max_actions"],
            max_uses=raw["max_uses"],
            allowed_themes=raw["allowed_themes"],
        )

    @classmethod
    def default(cls) -> "WindowLimits":
        return cls.from_mapping(DEFAULT_WINDOW_LIMITS_DATA)

    def to_dict(self) -> Dict[str, Any]:
        ttl = float(self.max_ttl_seconds)
        return {
            "max_ttl_seconds": int(ttl) if ttl.is_integer() else ttl,
            "max_targets": int(self.max_targets),
            "max_actions": int(self.max_actions),
            "max_uses": int(self.max_uses),
            "allowed_themes": list(self.allowed_themes),
        }


class DestructionPolicy:
    """Validated immutable collection of action destruction profiles."""

    def __init__(
        self,
        profiles: Mapping[str, Any],
        *,
        version: Any = DEFAULT_POLICY_VERSION,
        schema_version: Any = SCHEMA_VERSION,
        window_limits: Any = None,
    ):
        self.schema_version = _require_int(schema_version, "schema_version", 1)
        if self.schema_version != SCHEMA_VERSION:
            raise DestructionPolicyValidationError(
                f"unsupported schema_version: {self.schema_version}"
            )
        if not isinstance(version, str) or not version.strip() or len(version) > 64:
            raise DestructionPolicyValidationError(
                "version must be a non-empty string up to 64 characters"
            )
        self.version = version
        if window_limits is None:
            self.window_limits = WindowLimits.default()
        elif isinstance(window_limits, WindowLimits):
            self.window_limits = window_limits
        else:
            self.window_limits = WindowLimits.from_mapping(window_limits)
        if not isinstance(profiles, Mapping) or not profiles:
            raise DestructionPolicyValidationError("profiles must be a non-empty object")
        normalized: Dict[str, ActionProfile] = {}
        for raw_key, raw_profile in profiles.items():
            key = _validate_action_id(raw_key, "profiles key")
            profile = (
                raw_profile
                if isinstance(raw_profile, ActionProfile)
                else ActionProfile.from_mapping(raw_profile)
            )
            if profile.action_id != key:
                raise DestructionPolicyValidationError(
                    f"profile action_id {profile.action_id!r} does not match key {key!r}"
                )
            if key in normalized:
                raise DestructionPolicyValidationError(
                    f"duplicate action profile: {key}"
                )
            normalized[key] = profile
        self._profiles: Mapping[str, ActionProfile] = MappingProxyType(
            {key: normalized[key] for key in sorted(normalized)}
        )

    @classmethod
    def from_mapping(cls, raw: Any) -> "DestructionPolicy":
        if not isinstance(raw, Mapping):
            raise DestructionPolicyValidationError("policy must be a JSON object")
        allowed = {"schema_version", "version", "profiles", "window_limits"}
        required = {"schema_version", "version", "profiles"}
        unknown = sorted(str(key) for key in set(raw) - allowed)
        if unknown:
            raise DestructionPolicyValidationError(f"unknown policy field: {unknown[0]}")
        missing = sorted(required - set(raw))
        if missing:
            raise DestructionPolicyValidationError(f"missing policy field: {missing[0]}")
        profiles = raw.get("profiles")
        if not isinstance(profiles, Mapping):
            raise DestructionPolicyValidationError("profiles must be an object")
        return cls(
            profiles,
            version=raw["version"],
            schema_version=raw["schema_version"],
            window_limits=raw.get("window_limits"),
        )

    @property
    def profiles(self) -> Mapping[str, ActionProfile]:
        return self._profiles

    @property
    def action_ids(self) -> Tuple[str, ...]:
        return tuple(self._profiles)

    def get(self, action: Any) -> Optional[ActionProfile]:
        try:
            normalized = _normalize_lookup(action)
        except DestructionPolicyError:
            return None
        return self._profiles.get(normalized)

    def profile_for(self, action: Any) -> ActionProfile:
        normalized = _normalize_lookup(action)
        profile = self._profiles.get(normalized)
        if profile is None:
            raise UnknownActionProfileError(
                f"no destruction profile for action: {normalized or '<empty>'}"
            )
        return profile

    def authorization_tier_for(self, action: Any) -> int:
        return int(self.profile_for(action).authorization_tier)

    def require_tier(self, action: Any) -> int:
        return self.authorization_tier_for(action)

    def validate_complete(self, required_actions: Optional[Iterable[Any]] = None) -> None:
        if required_actions is None:
            try:
                from risk_policy import load_policy

                required_actions = load_policy().action_types
            except Exception as exc:
                raise DestructionPolicyValidationError(
                    f"cannot load required action list: {exc}"
                ) from exc
        missing = sorted(
            {
                _normalize_lookup(action)
                for action in required_actions
                if _normalize_lookup(action) not in self._profiles
            }
        )
        if missing:
            raise DestructionPolicyValidationError(
                "destruction policy is missing action profiles: " + ", ".join(missing)
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": int(self.schema_version),
            "version": str(self.version),
            "profiles": {
                action_id: self._profiles[action_id].to_dict()
                for action_id in sorted(self._profiles)
            },
            "window_limits": self.window_limits.to_dict(),
        }


def _normalize_lookup(action: Any) -> str:
    if isinstance(action, str):
        text = action.strip().upper()
    else:
        text = str(action or "").strip().upper()
    if not text:
        raise UnknownActionProfileError("action identifier is empty")
    if not _ACTION_ID_RE.match(text):
        raise UnknownActionProfileError(f"invalid action identifier: {action!r}")
    return text


def _strict_object_pairs(pairs: Any) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DestructionPolicyValidationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_path(path: Path) -> DestructionPolicy:
    try:
        exists = path.exists()
    except OSError as exc:
        raise DestructionPolicyLoadError(
            f"cannot inspect destruction policy {path}: {exc}"
        ) from exc
    if not exists:
        raise FileNotFoundError(f"destruction policy not found: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DestructionPolicyLoadError(
            f"cannot read destruction policy {path}: {exc}"
        ) from exc
    try:
        raw = json.loads(text, object_pairs_hook=_strict_object_pairs)
    except DestructionPolicyError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise DestructionPolicyLoadError(
            f"invalid destruction policy JSON {path}: {exc}"
        ) from exc
    return DestructionPolicy.from_mapping(raw)


def _resolve_policy_path(path: Optional[Any] = None) -> Path:
    if path is None:
        candidate = os.environ.get("PENTX_DESTRUCTION_POLICY") or DEFAULT_POLICY_PATH
        return Path(candidate).expanduser()
    return Path(path).expanduser()


@lru_cache(maxsize=16)
def _load_cached(
    path_text: str, modified_ns: int, size: int
) -> DestructionPolicy:
    del modified_ns, size
    return _load_path(Path(path_text))


def load_destruction_policy(
    path: Optional[Any] = None,
    *,
    require_complete: bool = False,
) -> DestructionPolicy:
    """Load and strictly validate a destruction policy document."""

    explicit = path is not None
    resolved = _resolve_policy_path(path)
    if explicit or os.environ.get("PENTX_DESTRUCTION_POLICY"):
        policy = _load_path(resolved)
    else:
        try:
            stat = resolved.stat()
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"destruction policy not found: {resolved}"
            ) from exc
        except OSError as exc:
            raise DestructionPolicyLoadError(
                f"cannot stat destruction policy {resolved}: {exc}"
            ) from exc
        policy = _load_cached(str(resolved.resolve()), stat.st_mtime_ns, stat.st_size)
    if require_complete:
        policy.validate_complete()
    return policy


load_policy = load_destruction_policy


def default_destruction_policy() -> DestructionPolicy:
    return load_destruction_policy()


def clear_destruction_policy_cache() -> None:
    _load_cached.cache_clear()


def coerce_destruction_policy(value: Any = None) -> DestructionPolicy:
    if value is None:
        return default_destruction_policy()
    if isinstance(value, DestructionPolicy):
        return value
    if isinstance(value, Mapping):
        return DestructionPolicy.from_mapping(value)
    if isinstance(value, (str, Path)):
        return load_destruction_policy(value)
    if hasattr(value, "profile_for") and callable(value.profile_for):
        return value
    raise DestructionPolicyError(
        "destruction policy must be a DestructionPolicy, mapping, or path"
    )


def profile_for_action(action: Any, policy: Any = None) -> ActionProfile:
    return coerce_destruction_policy(policy).profile_for(action)


def authorization_tier_for(action: Any, policy: Any = None) -> int:
    return coerce_destruction_policy(policy).authorization_tier_for(action)


get_profile = profile_for_action
tier_for_action = authorization_tier_for
