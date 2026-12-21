#!/usr/bin/env python3
"""Signed, single-use destructive windows for Tier 3 authorization.

Windows are canonical HMAC-SHA256 signed objects using the mandate signing key
and explicit domain separation (``pentx.destructive-window.v1``).  Each window
is bound to a mandate id/nonce, active policy, explicit target set, theme,
actions, and a bounded UTC time range.  Issuance and consumption are recorded
in a ``0600`` hash-chained JSONL store with file locking so concurrent
consumers cannot replay a window.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from destruction_policy import (
    DestructionPolicy,
    DestructionPolicyError,
    WindowLimits,
    coerce_destruction_policy,
)
from mandate import (
    DEFAULT_CLOCK_SKEW_SECONDS,
    HASH_PREFIX,
    SIGNATURE_PREFIX as MANDATE_SIGNATURE_PREFIX,
    MandateError,
    MandateMalformed,
    VerifiedMandate,
    canonical_json,
    load_key,
    parse_mandate,
    verify_mandate,
)
from scope_resolver import canonical_host


SCHEMA_VERSION = 1
WINDOW_SCHEMA_VERSION = SCHEMA_VERSION
WINDOW_VERSION = "1"
DOMAIN = "pentx.destructive-window.v1"
SIGNATURE_DOMAIN = DOMAIN
SIGNATURE_PREFIX = "hmac-sha256:"
HASH_PREFIX_LOCAL = "sha256:"
SIGNED_WINDOW_LABEL = "Signed-Window"
WINDOW_LABEL = SIGNED_WINDOW_LABEL
DEFAULT_STORE_FILENAME = "windows.jsonl"
DEFAULT_WINDOW_DIR = ".pentx/windows"
DEFAULT_WINDOW_TTL_SECONDS = 300.0
STORE_PERMISSIONS = 0o600

REQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "window_id",
        "mandate_id",
        "mandate_nonce",
        "policy_version",
        "policy_hash",
        "theme",
        "targets",
        "actions",
        "tier",
        "not_before",
        "expires_at",
        "use_limit",
        "signature",
    }
)
ALLOWED_FIELDS = REQUIRED_FIELDS

_WINDOW_ID_RE = re.compile(r"^win_[A-Za-z0-9._-]{1,64}$")
_ACTION_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_THEME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_POLICY_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SIGNATURE_RE = re.compile(r"^hmac-sha256:[0-9a-f]{64}$")
_SAFE_PATH_COMPONENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_EVENT_TYPES = frozenset({"issue", "consume", "revoke"})
_COMMON_EVENT_FIELDS = frozenset(
    {"schema_version", "type", "at", "actor", "prev_hash", "hash"}
)
_EVENT_FIELDS = {
    "issue": _COMMON_EVENT_FIELDS | {"window"},
    "consume": _COMMON_EVENT_FIELDS
    | {"window_id", "action", "target", "mission_id", "use_count"},
    "revoke": _COMMON_EVENT_FIELDS | {"window_id", "reason"},
}
_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: Dict[str, threading.RLock] = {}
_UNSET = object()


class DestructiveWindowError(ValueError):
    """Base error for fail-closed signed-window validation and storage."""

    code: str = "window_invalid"

    @property
    def error_code(self) -> str:
        return self.code

    def __str__(self) -> str:
        return f"{self.code}: {super().__str__()}"


class WindowInvalid(DestructiveWindowError):
    code = "window_invalid"


class WindowMalformed(WindowInvalid):
    code = "window_malformed"


class WindowSignatureInvalid(WindowInvalid):
    code = "window_signature_invalid"


class WindowPolicyMismatch(WindowInvalid):
    code = "window_policy_mismatch"


class WindowBindingMismatch(WindowInvalid):
    code = "window_binding_mismatch"


class WindowMandateMismatch(WindowBindingMismatch):
    code = "window_mandate_mismatch"


class WindowNonceMismatch(WindowBindingMismatch):
    code = "window_nonce_mismatch"


class WindowNotYetValid(WindowInvalid):
    code = "window_not_yet_valid"


class WindowExpired(WindowInvalid):
    code = "window_expired"


class WindowTargetDenied(WindowInvalid):
    code = "window_target_denied"


class WindowThemeDenied(WindowInvalid):
    code = "window_theme_denied"


class WindowActionDenied(WindowInvalid):
    code = "window_action_denied"


class WindowTierDenied(WindowInvalid):
    code = "window_tier_denied"


class WindowNotFound(WindowInvalid):
    code = "window_not_found"


class WindowAlreadyExists(WindowInvalid):
    code = "window_exists"


class WindowRevoked(WindowInvalid):
    code = "window_revoked"


class WindowMandateDenied(WindowBindingMismatch):
    code = "window_mandate_denied"


class WindowReplay(WindowInvalid):
    code = "window_replayed"

    def __init__(
        self,
        message: str = "",
        *,
        used_count: Optional[int] = None,
        use_limit: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.used_count = used_count
        self.use_limit = use_limit


class WindowConsumptionLimit(WindowReplay):
    code = "window_consumption_limit"


class WindowIntegrityError(DestructiveWindowError):
    code = "window_integrity_error"


class WindowKeyUnavailable(WindowInvalid):
    code = "window_key_unavailable"


@dataclass(frozen=True)
class DestructiveWindow:
    """Immutable view of a schema-valid signed destructive window."""

    schema_version: int
    window_id: str
    mandate_id: str
    mandate_nonce: str = field(repr=False)
    policy_version: str
    policy_hash: str
    theme: str
    targets: Tuple[str, ...]
    actions: Tuple[str, ...]
    tier: int
    not_before: str
    expires_at: str
    use_limit: int
    signature: str = field(repr=False, compare=False)

    @classmethod
    def from_mapping(cls, raw: Any) -> "DestructiveWindow":
        payload = parse_window(raw)
        _validate_window_structure(payload)
        return cls(
            schema_version=int(payload["schema_version"]),
            window_id=str(payload["window_id"]),
            mandate_id=str(payload["mandate_id"]),
            mandate_nonce=str(payload["mandate_nonce"]),
            policy_version=str(payload["policy_version"]),
            policy_hash=str(payload["policy_hash"]),
            theme=str(payload["theme"]),
            targets=tuple(
                _canonical_target(item, "targets") for item in payload["targets"]
            ),
            actions=tuple(str(item) for item in payload["actions"]),
            tier=int(payload["tier"]),
            not_before=str(payload["not_before"]),
            expires_at=str(payload["expires_at"]),
            use_limit=int(payload["use_limit"]),
            signature=str(payload["signature"]),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": int(self.schema_version),
            "window_id": self.window_id,
            "mandate_id": self.mandate_id,
            "mandate_nonce": self.mandate_nonce,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "theme": self.theme,
            "targets": list(self.targets),
            "actions": list(self.actions),
            "tier": int(self.tier),
            "not_before": self.not_before,
            "expires_at": self.expires_at,
            "use_limit": int(self.use_limit),
            "signature": self.signature,
        }


@dataclass
class WindowVerification:
    """Fail-closed result of signed-window verification."""

    verified: bool
    reason_code: str
    reason: str
    label: str = ""
    window_id: str = ""
    mandate_id: str = ""
    nonce: str = ""
    target: str = ""
    theme: str = ""
    action: str = ""
    targets: List[str] = field(default_factory=list)
    actions: List[str] = field(default_factory=list)
    tier: Optional[int] = None
    policy_version: str = ""
    policy_hash: str = ""
    use_limit: int = 0
    used_count: int = 0
    status: str = ""
    not_before: str = ""
    expires_at: str = ""
    checked_at: str = ""
    store_path: str = ""

    @property
    def allowed(self) -> bool:
        return self.verified

    @property
    def ok(self) -> bool:
        return self.verified

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": WINDOW_VERSION,
            "verified": bool(self.verified),
            "allowed": bool(self.verified),
            "label": self.label,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "window_id": self.window_id,
            "mandate_id": self.mandate_id,
            "nonce": self.nonce,
            "target": self.target,
            "theme": self.theme,
            "action": self.action,
            "targets": list(self.targets),
            "actions": list(self.actions),
            "tier": self.tier,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "use_limit": int(self.use_limit),
            "used_count": int(self.used_count),
            "status": self.status,
            "not_before": self.not_before,
            "expires_at": self.expires_at,
            "checked_at": self.checked_at,
            "store_path": self.store_path,
        }


SignedWindow = DestructiveWindow


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or not value or value != value.strip():
        raise WindowMalformed(f"{name} must be a UTC ISO-8601 string")
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise WindowMalformed(f"{name} must be a UTC ISO-8601 string") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise WindowMalformed(f"{name} must be a UTC ISO-8601 timestamp")
    return parsed.astimezone(timezone.utc)


def _coerce_now(value: Any) -> datetime:
    if value is None or value is _UNSET:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, bool):
        raise WindowMalformed("now must be a UTC datetime, timestamp, or ISO string")
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):
            raise WindowMalformed("now must be finite")
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise WindowMalformed("now is out of range") from exc
    if isinstance(value, str):
        return _parse_utc(value, "now")
    raise WindowMalformed("now must be a UTC datetime, timestamp, or ISO string")


def _strict_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON number: {token}")


def parse_window(raw: Any) -> Dict[str, Any]:
    """Parse a window mapping, string, or bytes strictly and copy it."""

    if isinstance(raw, DestructiveWindow):
        raw = raw.to_dict()
    if isinstance(raw, Mapping):
        for key in raw:
            if not isinstance(key, str):
                raise WindowMalformed("window JSON object keys must be strings")
        payload = copy.deepcopy(dict(raw))
        try:
            canonical_json(payload)
        except MandateMalformed as exc:
            raise WindowMalformed(f"window is not JSON-serializable: {exc}") from exc
        return payload
    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            text = bytes(raw).decode("utf-8")
        except UnicodeError as exc:
            raise WindowMalformed("window is not valid UTF-8 JSON") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise WindowMalformed("window must be a JSON object, string, or bytes")
    if not text.strip():
        raise WindowMalformed("window JSON must not be empty")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_pairs,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise WindowMalformed(f"window is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise WindowMalformed("window must be a JSON object")
    return parsed


def _key_material(key: Any = None, key_path: Optional[Any] = None) -> bytes:
    if key_path is not None:
        text = load_key(key_path)
        return text.encode("utf-8")
    if key is None:
        text = load_key()
        return text.encode("utf-8")
    if isinstance(key, Path):
        text = load_key(key)
        return text.encode("utf-8")
    if isinstance(key, bytes):
        if not key:
            raise WindowKeyUnavailable("window signing key is empty")
        return key
    if isinstance(key, str):
        if not key:
            raise WindowKeyUnavailable("window signing key is empty")
        return key.encode("utf-8")
    raise WindowKeyUnavailable("window signing key must be a string, bytes, or path")


def _unsigned(payload: Mapping[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in payload.items() if key != "signature"}


def _signing_bytes(payload: Mapping[str, Any]) -> bytes:
    return DOMAIN.encode("utf-8") + b"\n" + canonical_json(_unsigned(payload))


def compute_window_signature(
    payload: Mapping[str, Any],
    key: Any = None,
    *,
    key_path: Optional[Any] = None,
) -> str:
    """Compute ``hmac-sha256:<hex>`` with domain separation over unsigned fields."""

    if not isinstance(payload, Mapping):
        raise WindowMalformed("window payload must be an object")
    try:
        material = _key_material(key, key_path)
        body = _signing_bytes(payload)
    except MandateError as exc:
        raise WindowKeyUnavailable(str(exc)) from exc
    except MandateMalformed as exc:
        raise WindowMalformed(str(exc)) from exc
    digest = hmac.new(material, body, hashlib.sha256).hexdigest()
    return SIGNATURE_PREFIX + digest


def sign_window(
    payload: Mapping[str, Any],
    key: Any = None,
    *,
    key_path: Optional[Any] = None,
) -> Dict[str, Any]:
    """Return a signed copy of a window payload."""

    if not isinstance(payload, Mapping):
        raise WindowMalformed("window payload must be an object")
    unsigned = _unsigned(payload)
    signature = compute_window_signature(unsigned, key, key_path=key_path)
    signed = copy.deepcopy(unsigned)
    signed["signature"] = signature
    return signed


def verify_window_signature(
    payload: Any,
    key: Any = None,
    *,
    key_path: Optional[Any] = None,
) -> bool:
    try:
        parsed = parse_window(payload)
        signature = parsed.get("signature")
        if not isinstance(signature, str) or not signature:
            return False
        material = _key_material(key, key_path)
        expected = SIGNATURE_PREFIX + hmac.new(
            material, _signing_bytes(parsed), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(signature, expected)
    except (DestructiveWindowError, MandateError, ValueError, OSError):
        return False


def _canonical_target(value: Any, field_name: str = "target") -> str:
    if not isinstance(value, str):
        raise WindowMalformed(f"{field_name} entries must be strings")
    text = value.strip()
    if not text or "*" in text:
        raise WindowMalformed(f"{field_name} entries must be explicit hosts")
    if "://" not in text and "/" in text:
        raise WindowMalformed(f"{field_name} entries must be single hosts, not networks")
    canonical = canonical_host(text)
    if not canonical or "*" in canonical:
        raise WindowMalformed(f"{field_name} contains an invalid host")
    return canonical


def _validate_window_structure(payload: Mapping[str, Any]) -> None:
    if not isinstance(payload, Mapping):
        raise WindowMalformed("window must be an object")
    required = REQUIRED_FIELDS
    missing = sorted(required - set(payload))
    if missing:
        raise WindowMalformed(f"window is missing required fields: {missing}")
    unknown = sorted(set(payload) - ALLOWED_FIELDS)
    if unknown:
        raise WindowMalformed(f"window has unknown fields: {unknown}")
    schema_version = payload.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise WindowMalformed(
            f"unsupported window schema_version: {schema_version!r}"
        )
    window_id = payload.get("window_id")
    if not isinstance(window_id, str) or not _WINDOW_ID_RE.match(window_id):
        raise WindowMalformed("window_id must match win_<id>")
    for name in ("mandate_id", "mandate_nonce", "policy_version"):
        value = payload.get(name)
        if not isinstance(value, str) or not value or value != value.strip():
            raise WindowMalformed(f"window field {name} must be a non-empty string")
        if len(value) > 256 or any(ord(ch) < 32 for ch in value):
            raise WindowMalformed(f"window field {name} is malformed")
    if len(str(payload["mandate_nonce"])) < 16:
        raise WindowMalformed("window field mandate_nonce must be at least 16 characters")
    policy_hash = payload.get("policy_hash")
    if not isinstance(policy_hash, str) or not _POLICY_HASH_RE.match(policy_hash):
        raise WindowMalformed("window field policy_hash must match sha256:<hex>")
    theme = payload.get("theme")
    if not isinstance(theme, str) or not _THEME_RE.match(theme):
        raise WindowMalformed("window field theme is not a valid explicit theme")
    raw_targets = payload.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise WindowMalformed("window field targets must be a non-empty list")
    seen_targets: List[str] = []
    for raw in raw_targets:
        canonical = _canonical_target(raw, "window field targets")
        if canonical in seen_targets:
            raise WindowMalformed("window field targets must not contain duplicates")
        seen_targets.append(canonical)
    raw_actions = payload.get("actions")
    if not isinstance(raw_actions, list) or not raw_actions:
        raise WindowMalformed("window field actions must be a non-empty list")
    seen_actions: List[str] = []
    for raw in raw_actions:
        if not isinstance(raw, str) or not _ACTION_ID_RE.match(raw):
            raise WindowMalformed(
                "window field actions must contain canonical uppercase action ids"
            )
        if raw in seen_actions:
            raise WindowMalformed("window field actions must not contain duplicates")
        seen_actions.append(raw)
    tier = payload.get("tier")
    if type(tier) is not int or tier != 3:
        raise WindowTierDenied("destructive windows require tier 3")
    not_before = _parse_utc(payload.get("not_before"), "window field not_before")
    expires_at = _parse_utc(payload.get("expires_at"), "window field expires_at")
    if expires_at <= not_before:
        raise WindowMalformed("window expires_at must be after not_before")
    use_limit = payload.get("use_limit")
    if type(use_limit) is not int or use_limit < 1:
        raise WindowMalformed("window field use_limit must be a positive integer")
    signature = payload.get("signature")
    if not isinstance(signature, str) or not _SIGNATURE_RE.match(signature):
        raise WindowSignatureInvalid("window signature is malformed")


def _validate_window_policy(
    payload: Mapping[str, Any],
    *,
    policy: DestructionPolicy,
    limits: Optional[WindowLimits] = None,
) -> None:
    active_limits = limits or policy.window_limits
    theme = str(payload["theme"])
    if theme not in active_limits.allowed_themes:
        raise WindowThemeDenied("window theme is not allowed by the policy")
    targets = payload["targets"]
    if len(targets) > active_limits.max_targets:
        raise WindowMalformed("window contains too many targets for policy limits")
    actions = payload["actions"]
    if len(actions) > active_limits.max_actions:
        raise WindowMalformed("window contains too many actions for policy limits")
    if int(payload["use_limit"]) > active_limits.max_uses:
        raise WindowMalformed("window use_limit exceeds policy limits")
    not_before = _parse_utc(payload["not_before"], "window field not_before")
    expires_at = _parse_utc(payload["expires_at"], "window field expires_at")
    duration = (expires_at - not_before).total_seconds()
    if duration > active_limits.max_ttl_seconds:
        raise WindowMalformed("window duration exceeds policy limits")
    for action in actions:
        try:
            profile = policy.profile_for(action)
        except DestructionPolicyError as exc:
            raise WindowActionDenied(
                f"window action is not present in the destruction policy: {action}"
            ) from exc
        if profile.authorization_tier != 3:
            raise WindowActionDenied(
                f"window action {action} is not a Tier 3 action"
            )
        if not profile.allows_theme(theme):
            raise WindowThemeDenied(
                f"window theme is not allowed for action {action}"
            )


def validate_window_payload(
    payload: Any,
    *,
    policy: Any = None,
    limits: Optional[WindowLimits] = None,
    verify_signature: bool = False,
    key: Any = None,
    key_path: Optional[Any] = None,
) -> Dict[str, Any]:
    """Validate structure, policy limits, and optionally signature; return copy."""

    parsed = parse_window(payload)
    _validate_window_structure(parsed)
    active_policy = coerce_destruction_policy(policy)
    _validate_window_policy(parsed, policy=active_policy, limits=limits)
    if verify_signature:
        material = _key_material(key, key_path)
        expected = SIGNATURE_PREFIX + hmac.new(
            material, _signing_bytes(parsed), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(str(parsed.get("signature", "")), expected):
            raise WindowSignatureInvalid("window signature is invalid")
    return parsed


def _window_fields(payload: Mapping[str, Any]) -> Dict[str, Any]:
    raw_targets = payload.get("targets")
    targets = (
        [
            _canonical_target(item, "targets")
            for item in raw_targets
            if isinstance(raw_targets, list)
        ]
        if isinstance(raw_targets, list)
        else []
    )
    raw_actions = payload.get("actions")
    actions = (
        [str(item) for item in raw_actions if isinstance(item, str)]
        if isinstance(raw_actions, list)
        else []
    )
    use_limit = payload.get("use_limit")
    return {
        "window_id": str(payload.get("window_id", "")) if isinstance(payload.get("window_id"), str) else "",
        "mandate_id": str(payload.get("mandate_id", "")) if isinstance(payload.get("mandate_id"), str) else "",
        "nonce": str(payload.get("mandate_nonce", "")) if isinstance(payload.get("mandate_nonce"), str) else "",
        "theme": str(payload.get("theme", "")) if isinstance(payload.get("theme"), str) else "",
        "targets": targets,
        "actions": actions,
        "tier": payload.get("tier") if isinstance(payload.get("tier"), int) and not isinstance(payload.get("tier"), bool) else None,
        "policy_version": str(payload.get("policy_version", "")) if isinstance(payload.get("policy_version"), str) else "",
        "policy_hash": str(payload.get("policy_hash", "")) if isinstance(payload.get("policy_hash"), str) else "",
        "use_limit": int(use_limit) if type(use_limit) is int else 0,
        "not_before": str(payload.get("not_before", "")) if isinstance(payload.get("not_before"), str) else "",
        "expires_at": str(payload.get("expires_at", "")) if isinstance(payload.get("expires_at"), str) else "",
    }


def _failure(
    reason_code: str,
    reason: str,
    *,
    checked_at: str = "",
    payload: Optional[Mapping[str, Any]] = None,
    target: Any = None,
    action: Any = None,
    store_path: str = "",
    status: str = "",
    used_count: int = 0,
) -> WindowVerification:
    fields = _window_fields(payload) if isinstance(payload, Mapping) else {}
    canonical_target = ""
    if target is not None:
        try:
            canonical_target = _canonical_target(target)
        except DestructiveWindowError:
            canonical_target = str(target or "").strip().lower()
    canonical_action = str(action or "").strip().upper()
    return WindowVerification(
        verified=False,
        reason_code=reason_code,
        reason=reason,
        label="",
        window_id=str(fields.get("window_id", "")),
        mandate_id=str(fields.get("mandate_id", "")),
        nonce=str(fields.get("nonce", "")),
        target=canonical_target,
        theme=str(fields.get("theme", "")),
        action=canonical_action,
        targets=list(fields.get("targets", [])),
        actions=list(fields.get("actions", [])),
        tier=fields.get("tier"),
        policy_version=str(fields.get("policy_version", "")),
        policy_hash=str(fields.get("policy_hash", "")),
        use_limit=int(fields.get("use_limit", 0) or 0),
        used_count=int(used_count),
        status=status,
        not_before=str(fields.get("not_before", "")),
        expires_at=str(fields.get("expires_at", "")),
        checked_at=checked_at,
        store_path=store_path,
    )


def _success(
    payload: Mapping[str, Any],
    *,
    target: str,
    action: str,
    checked_at: str,
    used_count: int,
    status: str,
    store_path: str = "",
) -> WindowVerification:
    fields = _window_fields(payload)
    return WindowVerification(
        verified=True,
        reason_code="signed_window_verified",
        reason="signed destructive window verified",
        label=SIGNED_WINDOW_LABEL,
        window_id=str(fields["window_id"]),
        mandate_id=str(fields["mandate_id"]),
        nonce=str(fields["nonce"]),
        target=target,
        theme=str(fields["theme"]),
        action=action,
        targets=list(fields["targets"]),
        actions=list(fields["actions"]),
        tier=int(fields["tier"] or 0),
        policy_version=str(fields["policy_version"]),
        policy_hash=str(fields["policy_hash"]),
        use_limit=int(fields["use_limit"]),
        used_count=int(used_count),
        status=status,
        not_before=str(fields["not_before"]),
        expires_at=str(fields["expires_at"]),
        checked_at=checked_at,
        store_path=store_path,
    )


def _mandate_from_any(
    mandate: Any,
    *,
    key: Any = None,
    key_path: Optional[Any] = None,
    now: Optional[datetime] = None,
    policy_hash: Optional[str] = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
) -> VerifiedMandate:
    if isinstance(mandate, VerifiedMandate):
        return mandate
    if isinstance(mandate, Mapping) and "signature" not in mandate:
        raw = parse_mandate(mandate)
    else:
        raw = mandate
    expected_hash = policy_hash
    if isinstance(raw, Mapping):
        candidate = raw.get("policy_hash")
        if expected_hash is None and isinstance(candidate, str) and candidate:
            expected_hash = candidate
    try:
        material = _key_material(key, key_path)
    except MandateError as exc:
        raise WindowKeyUnavailable(str(exc)) from exc
    return verify_mandate(
        raw,
        key=material,
        now=now,
        policy_hash=expected_hash,
        clock_skew_seconds=clock_skew_seconds,
    )


def _mandate_max_tier(verified: VerifiedMandate) -> int:
    try:
        raw = verified.tier_limits.get("max_tier", 0)
        return int(raw) if not isinstance(raw, bool) else 0
    except (AttributeError, TypeError, ValueError):
        return 0


def _mandate_window_constraints(verified: VerifiedMandate) -> Dict[str, Any]:
    raw = verified.tier_limits.get("destructive_window")
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise WindowMandateDenied(
            "mandate destructive_window limits are malformed"
        )
    return dict(raw)


def _validate_mandate_window_constraints(
    payload: Mapping[str, Any],
    verified: VerifiedMandate,
) -> None:
    if _mandate_max_tier(verified) < 3:
        raise WindowTierDenied(
            "mandate max_tier does not authorize destructive windows"
        )
    constraints = _mandate_window_constraints(verified)
    if not constraints:
        return
    if constraints.get("enabled") is False:
        raise WindowMandateDenied("destructive windows are disabled by the mandate")
    if "max_targets" in constraints:
        if len(payload["targets"]) > int(constraints["max_targets"]):
            raise WindowMandateDenied(
                "window contains more targets than the mandate allows"
            )
    if "max_actions" in constraints:
        if len(payload["actions"]) > int(constraints["max_actions"]):
            raise WindowMandateDenied(
                "window contains more actions than the mandate allows"
            )
    max_uses = constraints.get("max_uses", constraints.get("use_limit"))
    if max_uses is not None and int(payload["use_limit"]) > int(max_uses):
        raise WindowMandateDenied(
            "window use_limit exceeds the mandate limit"
        )
    allowed_themes = constraints.get("allowed_themes")
    if allowed_themes is not None and payload["theme"] not in list(allowed_themes):
        raise WindowThemeDenied("window theme is not allowed by the mandate")
    not_before = _parse_utc(payload["not_before"], "window field not_before")
    expires_at = _parse_utc(payload["expires_at"], "window field expires_at")
    start_bound = constraints.get("start", constraints.get("not_before"))
    if start_bound is not None:
        bound = _parse_utc(start_bound, "mandate window start")
        if not_before < bound:
            raise WindowMandateDenied(
                "window starts before the mandate window allows"
            )
    end_bound = constraints.get("end", constraints.get("expires_at"))
    if end_bound is not None:
        bound = _parse_utc(end_bound, "mandate window end")
        if expires_at > bound:
            raise WindowMandateDenied(
                "window expires after the mandate window allows"
            )
    max_ttl = constraints.get("max_ttl_seconds")
    if max_ttl is not None:
        if (expires_at - not_before).total_seconds() > float(max_ttl):
            raise WindowMandateDenied(
                "window duration exceeds the mandate limit"
            )


def verify_destructive_window(
    window: Any,
    key: Any = None,
    now: Any = None,
    mandate: Any = None,
    *,
    key_path: Optional[Any] = None,
    policy: Any = None,
    destruction_policy: Any = None,
    limits: Optional[WindowLimits] = None,
    policy_hash: Optional[str] = None,
    target: Any = None,
    theme: Any = None,
    action: Any = None,
    tier: Any = None,
    store: Optional["WindowStore"] = None,
    consume: bool = False,
    actor: str = "",
    mission_id: str = "",
    expected_mandate_id: Optional[str] = None,
    expected_nonce: Optional[str] = None,
    expected_window_id: Optional[str] = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
) -> WindowVerification:
    """Verify signature, mandate binding, policy, scope, time, and replay state."""

    checked_at = ""
    payload: Dict[str, Any] = {}
    try:
        now_dt = _coerce_now(now)
        checked_at = _format_utc(now_dt)
        payload = parse_window(window)
        if not isinstance(payload, dict):
            raise WindowMalformed("window must be an object")
        signature = payload.get("signature")
        if not isinstance(signature, str) or not signature:
            raise WindowMalformed("window field signature must be a non-empty string")
        missing = sorted(REQUIRED_FIELDS - set(payload))
        if missing:
            raise WindowMalformed(f"window is missing required fields: {missing}")
        material = _key_material(key, key_path)
        expected_signature = SIGNATURE_PREFIX + hmac.new(
            material, _signing_bytes(payload), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            raise WindowSignatureInvalid("window signature is invalid")
        active_policy = coerce_destruction_policy(
            destruction_policy if destruction_policy is not None else policy
        )
        _validate_window_structure(payload)
        _validate_window_policy(payload, policy=active_policy, limits=limits)

        fields = _window_fields(payload)
        not_before = _parse_utc(payload["not_before"], "window field not_before")
        expires_at = _parse_utc(payload["expires_at"], "window field expires_at")

        verified_mandate: Optional[VerifiedMandate] = None
        mandate_expiry: Optional[datetime] = None
        if mandate is not None:
            try:
                verified_mandate = _mandate_from_any(
                    mandate,
                    key=key,
                    key_path=key_path,
                    now=now_dt,
                    policy_hash=policy_hash or str(payload["policy_hash"]),
                    clock_skew_seconds=clock_skew_seconds,
                )
            except MandateError as exc:
                code = getattr(exc, "error_code", "mandate_invalid") or "mandate_invalid"
                return _failure(
                    str(code),
                    f"window mandate verification failed: {type(exc).__name__}",
                    checked_at=checked_at,
                    payload=payload,
                    target=target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
            if not hmac.compare_digest(
                str(verified_mandate.mandate_id).encode("utf-8"),
                str(payload["mandate_id"]).encode("utf-8"),
            ):
                return _failure(
                    "window_mandate_mismatch",
                    "window mandate_id does not match the verified mandate",
                    checked_at=checked_at,
                    payload=payload,
                    target=target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
            if not hmac.compare_digest(
                str(verified_mandate.nonce).encode("utf-8"),
                str(payload["mandate_nonce"]).encode("utf-8"),
            ):
                return _failure(
                    "window_nonce_mismatch",
                    "window mandate_nonce does not match the verified mandate",
                    checked_at=checked_at,
                    payload=payload,
                    target=target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
            if not hmac.compare_digest(
                str(verified_mandate.policy_hash).encode("utf-8"),
                str(payload["policy_hash"]).encode("utf-8"),
            ):
                return _failure(
                    "window_policy_mismatch",
                    "window policy_hash does not match the verified mandate",
                    checked_at=checked_at,
                    payload=payload,
                    target=target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
            mandate_expiry = _parse_utc(
                verified_mandate.expires_at, "mandate expires_at"
            )
            try:
                _validate_mandate_window_constraints(payload, verified_mandate)
            except WindowInvalid as exc:
                return _failure(
                    exc.error_code,
                    str(exc),
                    checked_at=checked_at,
                    payload=payload,
                    target=target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )

        if policy_hash is not None:
            if not isinstance(policy_hash, str) or not hmac.compare_digest(
                str(payload["policy_hash"]).encode("utf-8"),
                policy_hash.encode("utf-8"),
            ):
                return _failure(
                    "window_policy_mismatch",
                    "window policy_hash does not match the active policy",
                    checked_at=checked_at,
                    payload=payload,
                    target=target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
        if str(payload["policy_version"]) != str(active_policy.version):
            return _failure(
                "window_policy_mismatch",
                "window policy_version does not match the active destruction policy",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )
        if expected_mandate_id is not None and not hmac.compare_digest(
            str(expected_mandate_id).encode("utf-8"),
            str(payload["mandate_id"]).encode("utf-8"),
        ):
            return _failure(
                "window_mandate_mismatch",
                "window mandate_id does not match the expected mandate",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )
        if expected_nonce is not None and not hmac.compare_digest(
            str(expected_nonce).encode("utf-8"),
            str(payload["mandate_nonce"]).encode("utf-8"),
        ):
            return _failure(
                "window_nonce_mismatch",
                "window mandate_nonce does not match the expected nonce",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )
        if expected_window_id is not None and not hmac.compare_digest(
            str(expected_window_id).encode("utf-8"),
            str(payload["window_id"]).encode("utf-8"),
        ):
            return _failure(
                "window_binding_mismatch",
                "window_id does not match the expected window",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )

        if mandate_expiry is not None and expires_at > mandate_expiry:
            return _failure(
                "window_binding_mismatch",
                "window expires after the mandate expiry",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )
        if now_dt < not_before:
            return _failure(
                "window_not_yet_valid",
                "window is not valid yet (not_before)",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )
        if now_dt >= expires_at:
            return _failure(
                "window_expired",
                "window has expired",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )
        if mandate_expiry is not None and now_dt >= mandate_expiry:
            return _failure(
                "mandate_expired",
                "window mandate has expired",
                checked_at=checked_at,
                payload=payload,
                target=target,
                action=action,
                store_path=str(getattr(store, "path", "") or ""),
            )

        canonical_target = ""
        if target is not None:
            canonical_target = _canonical_target(target)
            if canonical_target not in fields["targets"]:
                return _failure(
                    "window_target_denied",
                    "target is not present in the signed window",
                    checked_at=checked_at,
                    payload=payload,
                    target=canonical_target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
        if theme is not None:
            expected_theme = str(theme).strip()
            if not expected_theme or expected_theme != str(payload["theme"]):
                return _failure(
                    "window_theme_denied",
                    "theme is not authorized by the signed window",
                    checked_at=checked_at,
                    payload=payload,
                    target=canonical_target or target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
        canonical_action = ""
        if action is not None:
            canonical_action = str(action).strip().upper()
            if canonical_action not in fields["actions"]:
                return _failure(
                    "window_action_denied",
                    "action is not present in the signed window",
                    checked_at=checked_at,
                    payload=payload,
                    target=canonical_target or target,
                    action=canonical_action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
        if tier is not None:
            try:
                requested_tier = int(tier)
            except (TypeError, ValueError):
                requested_tier = -1
            if isinstance(tier, bool) or requested_tier != 3:
                return _failure(
                    "window_tier_denied",
                    "signed windows authorize Tier 3 actions only",
                    checked_at=checked_at,
                    payload=payload,
                    target=canonical_target or target,
                    action=canonical_action or action,
                    store_path=str(getattr(store, "path", "") or ""),
                )

        if consume:
            if not canonical_target:
                return _failure(
                    "window_target_denied",
                    "window consumption requires an explicit target",
                    checked_at=checked_at,
                    payload=payload,
                    target=target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )
            if not canonical_action:
                return _failure(
                    "window_action_denied",
                    "window consumption requires an explicit action",
                    checked_at=checked_at,
                    payload=payload,
                    target=canonical_target,
                    action=action,
                    store_path=str(getattr(store, "path", "") or ""),
                )

        used_count = 0
        status = "active"
        store_path = str(getattr(store, "path", "") or "")
        if store is not None or consume:
            active_store = store
            if active_store is None:
                active_store = WindowStore(
                    mandate_id=str(payload["mandate_id"]), clock=lambda: now_dt
                )
            store_path = str(active_store.path)
            if consume:
                try:
                    active_store.ensure_issued(
                        payload, actor=actor or "operator", now=now_dt
                    )
                    consumed = active_store.consume(
                        str(payload["window_id"]),
                        action=canonical_action,
                        target=canonical_target,
                        actor=actor or "operator",
                        mission_id=mission_id,
                        now=now_dt,
                    )
                except WindowRevoked:
                    return _failure(
                        "window_revoked",
                        "window has been revoked",
                        checked_at=checked_at,
                        payload=payload,
                        target=canonical_target or target,
                        action=canonical_action or action,
                        store_path=store_path,
                        status="revoked",
                    )
                except WindowConsumptionLimit as exc:
                    return _failure(
                        "window_consumption_limit",
                        "window use_limit has been reached",
                        checked_at=checked_at,
                        payload=payload,
                        target=canonical_target or target,
                        action=canonical_action or action,
                        store_path=store_path,
                        status="consumed",
                        used_count=(
                            int(exc.used_count)
                            if exc.used_count is not None
                            else int(fields["use_limit"])
                        ),
                    )
                except WindowReplay as exc:
                    return _failure(
                        "window_replayed",
                        "window replay denied",
                        checked_at=checked_at,
                        payload=payload,
                        target=canonical_target or target,
                        action=canonical_action or action,
                        store_path=store_path,
                        status="consumed",
                        used_count=(
                            int(exc.used_count)
                            if exc.used_count is not None
                            else int(fields["use_limit"])
                        ),
                    )
                except WindowNotFound:
                    return _failure(
                        "window_not_found",
                        "window is not issued in the store",
                        checked_at=checked_at,
                        payload=payload,
                        target=canonical_target or target,
                        action=canonical_action or action,
                        store_path=store_path,
                    )
                except WindowIntegrityError:
                    return _failure(
                        "window_integrity_error",
                        "window store integrity check failed",
                        checked_at=checked_at,
                        payload=payload,
                        target=canonical_target or target,
                        action=canonical_action or action,
                        store_path=store_path,
                    )
                used_count = int(consumed.get("use_count", 0))
                status = "consumed"
            else:
                try:
                    info = active_store.window_status(str(payload["window_id"]), now=now_dt)
                except WindowNotFound:
                    info = None
                except WindowIntegrityError:
                    return _failure(
                        "window_integrity_error",
                        "window store integrity check failed",
                        checked_at=checked_at,
                        payload=payload,
                        target=canonical_target or target,
                        action=canonical_action or action,
                        store_path=store_path,
                    )
                if info is not None:
                    status = str(info.get("status", "active"))
                    used_count = int(info.get("used_count", 0))
                    if status == "revoked":
                        return _failure(
                            "window_revoked",
                            "window has been revoked",
                            checked_at=checked_at,
                            payload=payload,
                            target=canonical_target or target,
                            action=canonical_action or action,
                            store_path=store_path,
                            status=status,
                            used_count=used_count,
                        )
                    if used_count >= int(payload["use_limit"]):
                        code = (
                            "window_replayed"
                            if int(payload["use_limit"]) == 1
                            else "window_consumption_limit"
                        )
                        return _failure(
                            code,
                            "window replay denied"
                            if code == "window_replayed"
                            else "window use_limit has been reached",
                            checked_at=checked_at,
                            payload=payload,
                            target=canonical_target or target,
                            action=canonical_action or action,
                            store_path=store_path,
                            status=status,
                            used_count=used_count,
                        )

        return _success(
            payload,
            target=canonical_target,
            action=canonical_action,
            checked_at=checked_at,
            used_count=used_count,
            status=status,
            store_path=store_path,
        )
    except WindowInvalid as exc:
        return _failure(
            exc.error_code,
            str(exc),
            checked_at=checked_at,
            payload=payload,
            target=target,
            action=action,
            store_path=str(getattr(store, "path", "") or ""),
        )
    except MandateError as exc:
        code = getattr(exc, "error_code", "mandate_invalid") or "mandate_invalid"
        return _failure(
            str(code),
            f"window verification failed: {type(exc).__name__}",
            checked_at=checked_at,
            payload=payload,
            target=target,
            action=action,
            store_path=str(getattr(store, "path", "") or ""),
        )
    except Exception as exc:
        return _failure(
            "window_invalid",
            f"window verification failed: {type(exc).__name__}",
            checked_at=checked_at,
            payload=payload,
            target=target,
            action=action,
            store_path=str(getattr(store, "path", "") or ""),
        )


def verify_window(
    window: Any,
    key: Any = None,
    now: Any = None,
    mandate: Any = None,
    **kwargs: Any,
) -> WindowVerification:
    return verify_destructive_window(window, key, now, mandate, **kwargs)


def verify_signed_window(
    window: Any,
    key: Any = None,
    now: Any = None,
    mandate: Any = None,
    **kwargs: Any,
) -> WindowVerification:
    return verify_destructive_window(window, key, now, mandate, **kwargs)


def create_destructive_window(
    mandate: Any,
    *,
    theme: str,
    targets: Any,
    actions: Any,
    key: Any = None,
    key_path: Optional[Any] = None,
    now: Any = None,
    not_before: Any = None,
    expires_at: Any = None,
    ttl_seconds: Optional[float] = None,
    use_limit: int = 1,
    window_id: Optional[str] = None,
    policy: Any = None,
    destruction_policy: Any = None,
    limits: Optional[WindowLimits] = None,
    policy_hash: Optional[str] = None,
    policy_version: Optional[str] = None,
    store: Optional["WindowStore"] = None,
    actor: str = "operator",
) -> Dict[str, Any]:
    """Create, sign, and optionally register a bounded destructive window."""

    now_dt = _coerce_now(now)
    active_policy = coerce_destruction_policy(
        destruction_policy if destruction_policy is not None else policy
    )
    active_limits = limits or active_policy.window_limits
    verified = _mandate_from_any(
        mandate,
        key=key,
        key_path=key_path,
        now=now_dt,
        policy_hash=policy_hash or (
            mandate.policy_hash if isinstance(mandate, VerifiedMandate) else None
        ),
    )
    if _mandate_max_tier(verified) < 3:
        raise WindowTierDenied(
            "mandate max_tier does not authorize destructive windows"
        )
    mandate_expiry = _parse_utc(verified.expires_at, "mandate expires_at")
    target_list = (
        [targets]
        if isinstance(targets, str)
        else list(targets)
        if isinstance(targets, (list, tuple))
        else None
    )
    if target_list is None:
        raise WindowMalformed("targets must be a list of hosts")
    action_list = (
        [actions]
        if isinstance(actions, str)
        else list(actions)
        if isinstance(actions, (list, tuple))
        else None
    )
    if action_list is None:
        raise WindowMalformed("actions must be a list of action ids")
    canonical_targets: List[str] = []
    for item in target_list:
        canonical = _canonical_target(item, "targets")
        if canonical in canonical_targets:
            raise WindowMalformed("targets must not contain duplicates")
        canonical_targets.append(canonical)
    canonical_targets.sort()
    canonical_actions: List[str] = []
    for raw in action_list:
        normalized = str(raw).strip().upper() if isinstance(raw, str) else ""
        if not normalized or not _ACTION_ID_RE.match(normalized):
            raise WindowMalformed("actions must contain canonical uppercase action ids")
        if normalized in canonical_actions:
            raise WindowMalformed("actions must not contain duplicates")
        canonical_actions.append(normalized)
    canonical_actions.sort()

    start_dt = _coerce_now(now_dt) if not_before is None else _coerce_now(not_before)
    if expires_at is not None:
        end_dt = _coerce_now(expires_at)
    else:
        ttl = (
            float(ttl_seconds)
            if ttl_seconds is not None
            else min(DEFAULT_WINDOW_TTL_SECONDS, active_limits.max_ttl_seconds)
        )
        if (
            isinstance(ttl_seconds, bool)
            or not math.isfinite(ttl)
            or ttl <= 0.0
        ):
            raise WindowMalformed("ttl_seconds must be a positive finite number")
        end_dt = datetime.fromtimestamp(
            start_dt.timestamp() + ttl, tz=timezone.utc
        )
    if end_dt <= start_dt:
        raise WindowMalformed("window expires_at must be after not_before")
    if end_dt > mandate_expiry:
        raise WindowBindingMismatch("window expires after the mandate expiry")
    if not isinstance(theme, str) or not _THEME_RE.match(theme.strip()):
        raise WindowThemeDenied("theme is not a valid explicit theme")
    if use_limit is None:
        use_limit = 1
    if type(use_limit) is not int or use_limit < 1:
        raise WindowMalformed("use_limit must be a positive integer")
    resolved_window_id = (
        str(window_id)
        if window_id is not None
        else "win_" + secrets.token_hex(8)
    )
    effective_policy_hash = policy_hash or verified.policy_hash
    effective_policy_version = policy_version or active_policy.version
    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "window_id": resolved_window_id,
        "mandate_id": verified.mandate_id,
        "mandate_nonce": verified.nonce,
        "policy_version": str(effective_policy_version),
        "policy_hash": str(effective_policy_hash),
        "theme": theme.strip(),
        "targets": canonical_targets,
        "actions": canonical_actions,
        "tier": 3,
        "not_before": _format_utc(start_dt),
        "expires_at": _format_utc(end_dt),
        "use_limit": use_limit,
    }
    _validate_window_structure({**payload, "signature": SIGNATURE_PREFIX + "0" * 64})
    _validate_window_policy(payload, policy=active_policy, limits=active_limits)
    _validate_mandate_window_constraints(payload, verified)
    if not hmac.compare_digest(
        str(effective_policy_hash), str(verified.policy_hash)
    ):
        raise WindowPolicyMismatch(
            "window policy_hash does not match the verified mandate"
        )
    signed = sign_window(payload, key, key_path=key_path)
    _validate_window_structure(signed)
    if store is not None:
        store.issue(signed, actor=actor, now=now_dt)
    return signed


def issue_window(
    mandate: Any,
    *,
    theme: str,
    targets: Any,
    actions: Any,
    **kwargs: Any,
) -> Dict[str, Any]:
    return create_destructive_window(
        mandate, theme=theme, targets=targets, actions=actions, **kwargs
    )


def issue_destructive_window(
    mandate: Any,
    *,
    theme: str,
    targets: Any,
    actions: Any,
    **kwargs: Any,
) -> Dict[str, Any]:
    return create_destructive_window(
        mandate, theme=theme, targets=targets, actions=actions, **kwargs
    )


create_window = create_destructive_window


def verify_window_or_raise(
    window: Any,
    key: Any = None,
    now: Any = None,
    mandate: Any = None,
    **kwargs: Any,
) -> WindowVerification:
    result = verify_destructive_window(window, key, now, mandate, **kwargs)
    if not result.verified:
        raise WindowInvalid(result.reason)
    return result


def default_window_root() -> Path:
    configured = os.environ.get("PENTX_WINDOW_DIR") or os.environ.get(
        "PENTX_WINDOWS_DIR"
    )
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".pentx" / "windows"


def resolve_window_store_path(
    mandate_id: Any,
    *,
    base_dir: Optional[Any] = None,
    filename: str = DEFAULT_STORE_FILENAME,
) -> Path:
    text = str(mandate_id or "").strip()
    if not text or not _SAFE_PATH_COMPONENT_RE.match(text) or text in (".", ".."):
        raise WindowMalformed("mandate_id is not safe for a window store path")
    if not filename or "/" in filename or "\\" in filename or filename in (".", ".."):
        raise WindowMalformed("window store filename is invalid")
    root = Path(base_dir).expanduser() if base_dir is not None else default_window_root()
    return root / text / filename


def _path_lock(path: Path) -> threading.RLock:
    key = str(path.expanduser().resolve(strict=False))
    with _LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock


def compute_record_hash(event: Mapping[str, Any], prev_hash: str) -> str:
    core = {key: value for key, value in event.items() if key != "hash"}
    body = str(prev_hash) + canonical_json(core).decode("utf-8")
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


record_hash = compute_record_hash


class WindowStore:
    """Append-only, hash-chained, lock-protected destructive window store."""

    def __init__(
        self,
        path: Optional[Any] = None,
        *,
        mandate_id: Optional[str] = None,
        base_dir: Optional[Any] = None,
        clock: Optional[Callable[[], Any]] = None,
    ):
        if path is None:
            if mandate_id is None:
                raise WindowMalformed("window store requires path or mandate_id")
            resolved = resolve_window_store_path(mandate_id, base_dir=base_dir)
        else:
            resolved = Path(path).expanduser()
            if resolved.exists() and resolved.is_dir():
                if mandate_id:
                    resolved = resolve_window_store_path(
                        mandate_id, base_dir=resolved
                    )
                else:
                    resolved = resolved / DEFAULT_STORE_FILENAME
            elif not resolved.suffix:
                if mandate_id:
                    resolved = resolve_window_store_path(
                        mandate_id, base_dir=resolved
                    )
                else:
                    # A non-existing suffix-less path is treated as the store file.
                    resolved = resolved
        self.path = resolved
        self.store_path = self.path
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = _path_lock(self.path)
        try:
            parent = self.path.parent
            if parent.is_symlink():
                raise WindowIntegrityError(
                    f"window store directory must not be a symlink: {parent}"
                )
            parent.mkdir(parents=True, exist_ok=True)
            if parent.is_symlink() or not parent.is_dir():
                raise WindowIntegrityError(
                    f"window store directory is not a directory: {parent}"
                )
        except WindowIntegrityError:
            raise
        except OSError as exc:
            raise WindowIntegrityError(
                f"cannot prepare window store directory: {exc}"
            ) from exc

    @contextlib.contextmanager
    def _file_lock(self):
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(self.lock_path), flags, STORE_PERMISSIONS)
        except OSError as exc:
            raise WindowIntegrityError(
                f"cannot open window store lock: {exc}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise WindowIntegrityError(
                    "window store lock must be a regular file"
                )
            try:
                os.fchmod(fd, STORE_PERMISSIONS)
            except OSError as exc:
                raise WindowIntegrityError(
                    f"cannot secure window store lock: {exc}"
                ) from exc
            handle = os.fdopen(fd, "a+")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        try:
            try:
                import fcntl
            except ImportError as exc:
                raise WindowIntegrityError(
                    "window store file locking is unavailable"
                ) from exc
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            except OSError as exc:
                raise WindowIntegrityError(
                    f"cannot lock window store: {exc}"
                ) from exc
            try:
                yield
            finally:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            handle.close()

    def _inspect_text(self, text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
        events: List[Dict[str, Any]] = []
        errors: List[str] = []
        prev_hash = ""
        windows: Dict[str, Dict[str, Any]] = {}
        consumed: Dict[str, int] = {}
        revoked: set = set()

        def record_error(index: int, message: str) -> None:
            errors.append(f"record {index} {message}")

        for index, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(
                    line,
                    object_pairs_hook=_strict_pairs,
                    parse_constant=_reject_constant,
                )
            except Exception as exc:
                record_error(index, f"invalid JSON: {type(exc).__name__}")
                continue
            if not isinstance(event, dict):
                record_error(index, "is not an object")
                continue
            actual_hash = event.get("hash")
            expected_hash = compute_record_hash(event, prev_hash)
            if not isinstance(actual_hash, str) or not hmac.compare_digest(
                actual_hash, expected_hash
            ):
                record_error(index, "hash mismatch")
            if str(event.get("prev_hash", "")) != prev_hash:
                record_error(index, "prev_hash mismatch")
            if type(event.get("schema_version")) is not int or event.get("schema_version") != SCHEMA_VERSION:
                record_error(index, "unsupported schema version")
            event_type = str(event.get("type", ""))
            if event_type not in _EVENT_TYPES:
                record_error(index, "has invalid event type")
            else:
                unknown = set(event) - _EVENT_FIELDS[event_type]
                if unknown:
                    record_error(index, "has unknown event fields")
            try:
                event_time = _parse_utc(event.get("at"), "event at")
            except DestructiveWindowError:
                record_error(index, "has invalid timestamp")
                event_time = None
            if not isinstance(event.get("actor"), str) or not str(event.get("actor")):
                record_error(index, "has invalid actor")
            if event_type == "issue":
                raw_window = event.get("window")
                try:
                    if not isinstance(raw_window, dict):
                        raise WindowMalformed("window must be an object")
                    _validate_window_structure(raw_window)
                    window_id = str(raw_window["window_id"])
                    if window_id in windows:
                        raise WindowMalformed("duplicate issue for window_id")
                    windows[window_id] = copy.deepcopy(raw_window)
                    consumed[window_id] = 0
                except DestructiveWindowError as exc:
                    record_error(index, f"has invalid window: {exc}")
            elif event_type == "consume":
                consume_id = event.get("window_id")
                if not isinstance(consume_id, str) or consume_id not in windows:
                    record_error(index, "references an unknown window")
                else:
                    if consume_id in revoked:
                        record_error(index, "consumes a revoked window")
                    use_count = event.get("use_count")
                    previous_count = consumed.get(consume_id, 0)
                    if type(use_count) is not int or use_count != previous_count + 1:
                        record_error(index, "has invalid use_count")
                    else:
                        limit = int(windows[consume_id]["use_limit"])
                        if use_count > limit:
                            record_error(index, "exceeds window use_limit")
                        consumed[consume_id] = use_count
                    if not isinstance(event.get("action"), str) or not str(event.get("action")):
                        record_error(index, "has invalid action")
                    if not isinstance(event.get("target"), str) or not str(event.get("target")):
                        record_error(index, "has invalid target")
                    if not isinstance(event.get("mission_id"), str):
                        record_error(index, "has invalid mission_id")
            elif event_type == "revoke":
                revoke_id = event.get("window_id")
                if not isinstance(revoke_id, str) or revoke_id not in windows:
                    record_error(index, "references an unknown window")
                else:
                    if revoke_id in revoked:
                        record_error(index, "duplicate revoke")
                    revoked.add(revoke_id)
                if not isinstance(event.get("reason"), str):
                    record_error(index, "has invalid reason")
            events.append(event)
            prev_hash = str(actual_hash or "")
        return events, errors

    def _inspect_file_locked(self) -> Tuple[List[Dict[str, Any]], List[str]]:
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return [], []
        except OSError as exc:
            return [], [f"cannot inspect window store: {exc}"]
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            return [], ["window store must be a regular file"]
        if stat.S_IMODE(info.st_mode) & 0o077:
            return [], ["window store must have private 0600 permissions"]
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            return [], [f"cannot read window store: {exc}"]
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            return [], ["window store is not valid UTF-8"]
        return self._inspect_text(text)

    def _load_locked(self) -> List[Dict[str, Any]]:
        events, errors = self._inspect_file_locked()
        if errors:
            raise WindowIntegrityError(errors[0])
        return events

    def _append_locked(
        self,
        event: Dict[str, Any],
        events: Sequence[Dict[str, Any]],
        *,
        at: datetime,
    ) -> Dict[str, Any]:
        record = copy.deepcopy(dict(event))
        record["schema_version"] = SCHEMA_VERSION
        record["at"] = _format_utc(at)
        prev_hash = str(events[-1].get("hash", "")) if events else ""
        record["prev_hash"] = prev_hash
        record["hash"] = compute_record_hash(record, prev_hash)
        needs_newline = False
        try:
            existing = self.path.lstat()
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise WindowIntegrityError(
                f"cannot inspect window store: {exc}"
            ) from exc
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
                raise WindowIntegrityError("window store must be a regular file")
            if stat.S_IMODE(existing.st_mode) & 0o077:
                raise WindowIntegrityError(
                    "window store must have private 0600 permissions"
                )
            if existing.st_size > 0:
                try:
                    with self.path.open("rb") as probe:
                        probe.seek(-1, os.SEEK_END)
                        needs_newline = probe.read(1) != b"\n"
                except OSError as exc:
                    raise WindowIntegrityError(
                        f"cannot inspect window store: {exc}"
                    ) from exc
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(self.path), flags, STORE_PERMISSIONS)
        except OSError as exc:
            raise WindowIntegrityError(
                f"cannot append window store: {exc}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise WindowIntegrityError("window store must be a regular file")
            os.fchmod(fd, STORE_PERMISSIONS)
            body = canonical_json(record) + b"\n"
            if needs_newline:
                body = b"\n" + body
            offset = 0
            while offset < len(body):
                offset += os.write(fd, body[offset:])
            os.fsync(fd)
        except WindowIntegrityError:
            raise
        except OSError as exc:
            raise WindowIntegrityError(
                f"cannot append window store: {exc}"
            ) from exc
        finally:
            os.close(fd)
        return record

    @staticmethod
    def _state_from_events(
        events: Sequence[Dict[str, Any]],
    ) -> Dict[str, Dict[str, Any]]:
        states: Dict[str, Dict[str, Any]] = {}
        for event in events:
            kind = event.get("type")
            if kind == "issue":
                window = copy.deepcopy(event["window"])
                window_id = str(window["window_id"])
                states[window_id] = {
                    "window": window,
                    "issued_at": str(event.get("at", "")),
                    "used_count": 0,
                    "consumed_at": "",
                    "revoked_at": "",
                    "revocation_reason": "",
                    "revoked_by": "",
                }
            elif kind == "consume":
                state = states.get(str(event.get("window_id")))
                if state is not None:
                    state["used_count"] = int(event.get("use_count", 0))
                    state["consumed_at"] = str(event.get("at", ""))
            elif kind == "revoke":
                state = states.get(str(event.get("window_id")))
                if state is not None:
                    state["revoked_at"] = str(event.get("at", ""))
                    state["revocation_reason"] = str(event.get("reason", ""))
                    state["revoked_by"] = str(event.get("actor", ""))
        return states

    def assert_integrity(self) -> None:
        with self._lock:
            with self._file_lock():
                self._load_locked()

    def verify_chain(self) -> List[str]:
        with self._lock:
            with self._file_lock():
                _, errors = self._inspect_file_locked()
        return errors

    def events(self) -> List[Dict[str, Any]]:
        with self._lock:
            with self._file_lock():
                return copy.deepcopy(self._load_locked())

    def issue(
        self,
        window: Any,
        *,
        actor: str = "operator",
        now: Any = None,
    ) -> Dict[str, Any]:
        payload = parse_window(window)
        _validate_window_structure(payload)
        at = _coerce_now(now if now is not None else self.clock())
        if not str(actor or "").strip():
            raise WindowMalformed("actor must not be empty")
        with self._lock:
            with self._file_lock():
                events = self._load_locked()
                states = self._state_from_events(events)
                window_id = str(payload["window_id"])
                if window_id in states:
                    raise WindowAlreadyExists(f"window already exists: {window_id}")
                stored = copy.deepcopy(payload)
                self._append_locked(
                    {
                        "type": "issue",
                        "actor": str(actor),
                        "window": stored,
                    },
                    events,
                    at=at,
                )
                return copy.deepcopy(stored)

    def ensure_issued(
        self,
        window: Any,
        *,
        actor: str = "operator",
        now: Any = None,
    ) -> Dict[str, Any]:
        payload = parse_window(window)
        _validate_window_structure(payload)
        at = _coerce_now(now if now is not None else self.clock())
        with self._lock:
            with self._file_lock():
                events = self._load_locked()
                states = self._state_from_events(events)
                window_id = str(payload["window_id"])
                existing = states.get(window_id)
                if existing is not None:
                    if canonical_json(existing["window"]) != canonical_json(payload):
                        raise WindowIntegrityError(
                            "issued window does not match the supplied signed window"
                        )
                    return copy.deepcopy(existing["window"])
                self._append_locked(
                    {"type": "issue", "actor": str(actor), "window": payload},
                    events,
                    at=at,
                )
                return copy.deepcopy(payload)

    def get(self, window_id: Any) -> Optional[Dict[str, Any]]:
        target = str(window_id or "")
        with self._lock:
            with self._file_lock():
                events = self._load_locked()
                states = self._state_from_events(events)
                existing = states.get(target)
                if existing is None:
                    return None
                return copy.deepcopy(existing["window"])

    get_window = get

    def window_status(
        self,
        window_id: Any,
        *,
        now: Any = None,
    ) -> Dict[str, Any]:
        at = _coerce_now(now if now is not None else self.clock())
        target = str(window_id or "")
        with self._lock:
            with self._file_lock():
                events = self._load_locked()
                states = self._state_from_events(events)
                state = states.get(target)
                if state is None:
                    raise WindowNotFound(f"window not found: {target}")
                window = state["window"]
                used_count = int(state["used_count"])
                use_limit = int(window["use_limit"])
                not_before = _parse_utc(window["not_before"], "not_before")
                expires_at = _parse_utc(window["expires_at"], "expires_at")
                if state["revoked_at"]:
                    status_value = "revoked"
                elif used_count >= use_limit:
                    status_value = "consumed"
                elif at < not_before:
                    status_value = "not_yet_valid"
                elif at >= expires_at:
                    status_value = "expired"
                else:
                    status_value = "active"
                return {
                    "schema_version": SCHEMA_VERSION,
                    "window_id": str(window["window_id"]),
                    "mandate_id": str(window["mandate_id"]),
                    "theme": str(window["theme"]),
                    "targets": list(window["targets"]),
                    "actions": list(window["actions"]),
                    "tier": int(window["tier"]),
                    "policy_version": str(window["policy_version"]),
                    "policy_hash": str(window["policy_hash"]),
                    "not_before": str(window["not_before"]),
                    "expires_at": str(window["expires_at"]),
                    "use_limit": use_limit,
                    "used_count": used_count,
                    "issued_at": str(state["issued_at"]),
                    "consumed_at": str(state["consumed_at"]),
                    "revoked_at": str(state["revoked_at"]),
                    "revocation_reason": str(state["revocation_reason"]),
                    "revoked_by": str(state["revoked_by"]),
                    "status": status_value,
                    "store_path": str(self.path),
                }

    def status(self, window_id: Any = None, *, now: Any = None) -> Any:
        if window_id is not None:
            return self.window_status(window_id, now=now)
        return self.list_windows(now=now)

    def list_windows(self, *, now: Any = None) -> List[Dict[str, Any]]:
        at = _coerce_now(now if now is not None else self.clock())
        with self._lock:
            with self._file_lock():
                events = self._load_locked()
                states = self._state_from_events(events)
                results: List[Dict[str, Any]] = []
                for window_id in states:
                    window = states[window_id]["window"]
                    used_count = int(states[window_id]["used_count"])
                    use_limit = int(window["use_limit"])
                    not_before = _parse_utc(window["not_before"], "not_before")
                    expires_at = _parse_utc(window["expires_at"], "expires_at")
                    if states[window_id]["revoked_at"]:
                        status_value = "revoked"
                    elif used_count >= use_limit:
                        status_value = "consumed"
                    elif at < not_before:
                        status_value = "not_yet_valid"
                    elif at >= expires_at:
                        status_value = "expired"
                    else:
                        status_value = "active"
                    results.append(
                        {
                            "schema_version": SCHEMA_VERSION,
                            "window_id": window_id,
                            "mandate_id": str(window["mandate_id"]),
                            "theme": str(window["theme"]),
                            "targets": list(window["targets"]),
                            "actions": list(window["actions"]),
                            "tier": int(window["tier"]),
                            "policy_version": str(window["policy_version"]),
                            "policy_hash": str(window["policy_hash"]),
                            "not_before": str(window["not_before"]),
                            "expires_at": str(window["expires_at"]),
                            "use_limit": use_limit,
                            "used_count": used_count,
                            "issued_at": str(states[window_id]["issued_at"]),
                            "consumed_at": str(states[window_id]["consumed_at"]),
                            "revoked_at": str(states[window_id]["revoked_at"]),
                            "revocation_reason": str(
                                states[window_id]["revocation_reason"]
                            ),
                            "revoked_by": str(states[window_id]["revoked_by"]),
                            "status": status_value,
                            "store_path": str(self.path),
                        }
                    )
                return results

    list = list_windows

    def revoke(
        self,
        window_id: Any,
        *,
        actor: str = "operator",
        reason: str = "",
        now: Any = None,
    ) -> Dict[str, Any]:
        target = str(window_id or "")
        at = _coerce_now(now if now is not None else self.clock())
        if not str(actor or "").strip():
            raise WindowMalformed("actor must not be empty")
        with self._lock:
            with self._file_lock():
                events = self._load_locked()
                states = self._state_from_events(events)
                state = states.get(target)
                if state is None:
                    raise WindowNotFound(f"window not found: {target}")
                if not state["revoked_at"]:
                    self._append_locked(
                        {
                            "type": "revoke",
                            "actor": str(actor),
                            "window_id": target,
                            "reason": str(reason or ""),
                        },
                        events,
                        at=at,
                    )
        return self.window_status(target, now=at)

    def consume(
        self,
        window_id: Any,
        *,
        action: str = "",
        target: str = "",
        actor: str = "operator",
        mission_id: str = "",
        now: Any = None,
    ) -> Dict[str, Any]:
        target_id = str(window_id or "")
        at = _coerce_now(now if now is not None else self.clock())
        if not str(actor or "").strip():
            raise WindowMalformed("actor must not be empty")
        with self._lock:
            with self._file_lock():
                events = self._load_locked()
                states = self._state_from_events(events)
                state = states.get(target_id)
                if state is None:
                    raise WindowNotFound(f"window not found: {target_id}")
                if state["revoked_at"]:
                    raise WindowRevoked(f"window is revoked: {target_id}")
                window = state["window"]
                used_count = int(state["used_count"])
                use_limit = int(window["use_limit"])
                if used_count >= use_limit:
                    if use_limit == 1:
                        raise WindowReplay(
                            f"window replay denied: {target_id}",
                            used_count=used_count,
                            use_limit=use_limit,
                        )
                    raise WindowConsumptionLimit(
                        f"window use_limit reached: {use_limit}",
                        used_count=used_count,
                        use_limit=use_limit,
                    )
                normalized_action = str(action or "").strip().upper()
                if not normalized_action:
                    raise WindowActionDenied(
                        "window consumption requires an explicit action"
                    )
                if normalized_action not in window["actions"]:
                    raise WindowActionDenied(
                        "action is not present in the signed window"
                    )
                canonical_target = _canonical_target(target)
                allowed_targets = {
                    _canonical_target(item) for item in window["targets"]
                }
                if canonical_target not in allowed_targets:
                    raise WindowTargetDenied(
                        "target is not present in the signed window"
                    )
                event = self._append_locked(
                    {
                        "type": "consume",
                        "actor": str(actor),
                        "window_id": target_id,
                        "action": normalized_action,
                        "target": canonical_target,
                        "mission_id": str(mission_id or ""),
                        "use_count": used_count + 1,
                    },
                    events,
                    at=at,
                )
                return {
                    "schema_version": SCHEMA_VERSION,
                    "type": "consume",
                    "at": str(event["at"]),
                    "window_id": target_id,
                    "action": normalized_action,
                    "target": canonical_target,
                    "actor": str(actor),
                    "mission_id": str(mission_id or ""),
                    "use_count": used_count + 1,
                    "use_limit": use_limit,
                    "status": "consumed",
                    "hash": str(event["hash"]),
                    "prev_hash": str(event["prev_hash"]),
                }


__all__ = [
    "ALLOWED_FIELDS",
    "DEFAULT_STORE_FILENAME",
    "DEFAULT_WINDOW_TTL_SECONDS",
    "DOMAIN",
    "DestructiveWindow",
    "DestructiveWindowError",
    "REQUIRED_FIELDS",
    "SCHEMA_VERSION",
    "SIGNATURE_DOMAIN",
    "SIGNATURE_PREFIX",
    "SIGNED_WINDOW_LABEL",
    "SignedWindow",
    "WINDOW_LABEL",
    "WINDOW_SCHEMA_VERSION",
    "WINDOW_VERSION",
    "WindowActionDenied",
    "WindowAlreadyExists",
    "WindowBindingMismatch",
    "WindowConsumptionLimit",
    "WindowExpired",
    "WindowIntegrityError",
    "WindowInvalid",
    "WindowKeyUnavailable",
    "WindowMalformed",
    "WindowMandateDenied",
    "WindowMandateMismatch",
    "WindowNonceMismatch",
    "WindowNotFound",
    "WindowNotYetValid",
    "WindowPolicyMismatch",
    "WindowReplay",
    "WindowRevoked",
    "WindowSignatureInvalid",
    "WindowStore",
    "WindowTargetDenied",
    "WindowThemeDenied",
    "WindowTierDenied",
    "WindowVerification",
    "compute_record_hash",
    "compute_window_signature",
    "create_destructive_window",
    "create_window",
    "default_window_root",
    "issue_destructive_window",
    "issue_window",
    "parse_window",
    "record_hash",
    "resolve_window_store_path",
    "sign_window",
    "validate_window_payload",
    "verify_destructive_window",
    "verify_signed_window",
    "verify_window",
    "verify_window_or_raise",
    "verify_window_signature",
]
