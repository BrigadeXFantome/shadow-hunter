#!/usr/bin/env python3
"""Canonical HMAC-SHA256 mandate parsing and verification.

Mandates are canonical JSON objects signed with HMAC-SHA256 using a local key
stored with ``0600`` permissions at ``~/.pentx/mandate.key``.  The signature
covers every field except ``signature`` itself; ``plan_hash`` is carried as an
audit reference only and never grants authorization.
"""

from __future__ import annotations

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
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union


SCHEMA_VERSION = "1.0"
SIGNATURE_PREFIX = "hmac-sha256:"
HASH_PREFIX = "sha256:"
DEFAULT_KEY_DIR = ".pentx"
DEFAULT_KEY_FILENAME = "mandate.key"
DEFAULT_MANDATE_FILENAME = "mandate.json"
DEFAULT_TTL_SECONDS = 8 * 60 * 60
KEY_PERMISSIONS = 0o600
MANDATE_PERMISSIONS = 0o600
DEFAULT_CLOCK_SKEW_SECONDS = 60
CLOCK_SKEW_SECONDS = DEFAULT_CLOCK_SKEW_SECONDS

SCOPE_MODES = frozenset({"active", "passive", "contextual", "out"})
REQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "mandate_id",
        "mission_id",
        "operator",
        "goal",
        "scope_roots",
        "tier_limits",
        "budget",
        "issued_at",
        "expires_at",
        "nonce",
        "policy_version",
        "policy_hash",
        "plan_hash",
        "signature",
    }
)
OPTIONAL_FIELDS = frozenset(
    {
        "scope_exclusions",
        "autonomy",
        "context",
        "amendments",
    }
)
ALLOWED_FIELDS = REQUIRED_FIELDS | OPTIONAL_FIELDS
AUTONOMY_MODES = frozenset({"co_pilot", "auto_pilot"})
AUTO_APPROVAL_FLAGS = frozenset(
    {
        "scope_extension_within_root",
        "tier_escalation_within_max",
        "budget_adjustment_within_20_percent",
    }
)
AMENDMENT_TYPES = frozenset(
    {
        "scope_extension",
        "ephemeral_addition",
        "tier_escalation",
        "budget_adjustment",
        "scope_exclusion",
    }
)
AMENDMENT_STATUSES = frozenset({"proposed", "approved", "rejected", "applied"})
_WINDOW_THEME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")

KeyMaterial = Union[str, bytes]
MandateInput = Union[bytes, bytearray, memoryview, str, Mapping[str, Any]]


class MandateError(ValueError):
    """Base class for fail-closed mandate errors."""

    code: str = "mandate_invalid"

    @property
    def error_code(self) -> str:
        return self.code

    def __str__(self) -> str:
        return f"{self.code}: {super().__str__()}"


class MandateInvalid(MandateError):
    """Raised when a mandate cannot authorize the requested context."""

    code = "mandate_invalid"


class MandateMissing(MandateError):
    """Raised when no mandate bytes are available."""

    code = "mandate_missing"


class MandateMalformed(MandateError):
    """Raised when mandate JSON or a field is malformed."""

    code = "mandate_malformed"


class MandateSignatureInvalid(MandateError):
    """Raised when the mandate HMAC does not verify."""

    code = "mandate_signature_invalid"


class MandateExpired(MandateError):
    """Raised when the mandate expiry plus skew has passed."""

    code = "mandate_expired"


class MandatePolicyMismatch(MandateError):
    """Raised when the mandate is bound to another policy hash."""

    code = "mandate_policy_mismatch"


class MandateKeyUnavailable(MandateError):
    """Raised when the local mandate signing key is missing or unsafe."""

    code = "mandate_key_unavailable"


class MandateMismatch(MandateInvalid):
    """Raised when mission, mandate id, or nonce binding does not match."""

    code = "mandate_mismatch"


MandateKeyError = MandateKeyUnavailable


@dataclass(frozen=True)
class VerifiedMandate:
    """A signature-verified, schema-validated mandate."""

    schema_version: str
    mandate_id: str
    mission_id: str
    operator: str
    goal: str
    scope_roots: List[Dict[str, Any]]
    tier_limits: Dict[str, Any]
    budget: Dict[str, Any]
    issued_at: str
    expires_at: str
    nonce: str
    policy_version: str
    policy_hash: str
    plan_hash: str
    signature: str = field(repr=False, compare=False)
    scope_exclusions: List[Any] = field(default_factory=list)
    autonomy: Dict[str, Any] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)
    amendments: List[Dict[str, Any]] = field(default_factory=list)


def _json_ready(value: Any, seen: Optional[set] = None) -> Any:
    if seen is None:
        seen = set()
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise MandateMalformed("mandate JSON numbers must be finite")
        return value
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in seen:
            raise MandateMalformed("mandate JSON contains a reference cycle")
        seen.add(identity)
        try:
            result: Dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise MandateMalformed("mandate JSON object keys must be strings")
                result[key] = _json_ready(item, seen)
            return result
        finally:
            seen.discard(identity)
    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in seen:
            raise MandateMalformed("mandate JSON contains a reference cycle")
        seen.add(identity)
        try:
            return [_json_ready(item, seen) for item in value]
        finally:
            seen.discard(identity)
    raise MandateMalformed(
        f"unsupported mandate JSON value type: {type(value).__name__}"
    )


def canonical_json(payload: Any) -> bytes:
    """Return deterministic UTF-8 canonical JSON bytes for signing."""

    value = _json_ready(payload)
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise MandateMalformed(
            f"mandate cannot be canonicalized: {exc}"
        ) from exc
    return text.encode("utf-8")


def _object_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON number: {token}")


def parse_mandate(raw: MandateInput) -> Dict[str, Any]:
    """Parse mandate JSON strictly, rejecting duplicate keys and non-finite values."""

    if raw is None:
        raise MandateMissing("mandate is missing; expected signed canonical JSON")
    if isinstance(raw, Mapping):
        for key in raw:
            if not isinstance(key, str):
                raise MandateMalformed("mandate JSON object keys must be strings")
        return dict(raw)
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw)
        if not raw_bytes.strip():
            raise MandateMissing("mandate is missing; expected signed canonical JSON")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeError as exc:
            raise MandateMalformed("mandate is not valid UTF-8 JSON") from exc
    elif isinstance(raw, str):
        if not raw.strip():
            raise MandateMissing("mandate is missing; expected signed canonical JSON")
        text = raw
    else:
        raise MandateMalformed(
            f"unsupported mandate input type: {type(raw).__name__}"
        )
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise MandateMalformed(f"mandate is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise MandateMalformed("mandate must be a JSON object")
    return parsed


parse_mandate_json = parse_mandate


def default_key_path() -> Path:
    return Path.home() / DEFAULT_KEY_DIR / DEFAULT_KEY_FILENAME


def resolve_key_path(key_path: Optional[Union[str, Path]] = None) -> Path:
    if key_path is None or str(key_path) == "":
        return default_key_path()
    return Path(key_path).expanduser()


def default_mandate_path() -> Path:
    return Path.home() / DEFAULT_KEY_DIR / DEFAULT_MANDATE_FILENAME


def resolve_mandate_path(path: Optional[Union[str, Path]] = None) -> Path:
    if path is None or str(path) == "":
        return default_mandate_path()
    return Path(path).expanduser()


def load_key(key_path: Optional[Union[str, Path]] = None) -> str:
    """Load the local mandate key after checking file type and ``0600`` mode."""

    path = resolve_key_path(key_path)
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise MandateKeyUnavailable(
            f"mandate key missing at {path}; run: pentx mandate init"
        ) from exc
    except OSError as exc:
        raise MandateKeyUnavailable(
            f"cannot inspect mandate key at {path}: {exc.strerror or exc}; "
            "run: pentx mandate init"
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise MandateKeyUnavailable(
            f"mandate key at {path} must be a regular file; "
            "remove it manually and run: pentx mandate init"
        )
    mode = stat.S_IMODE(info.st_mode)
    if mode != KEY_PERMISSIONS:
        raise MandateKeyUnavailable(
            f"mandate key at {path} must have permissions 0600 "
            f"(found {mode:04o}); run: chmod 600 {path} or "
            "pentx mandate init --rotate"
        )
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise MandateKeyUnavailable(
            f"cannot read mandate key at {path}; run: pentx mandate init --rotate"
        ) from exc
    key = raw.strip()
    if not key or "\n" in key or "\r" in key:
        raise MandateKeyUnavailable(
            f"mandate key at {path} is empty or malformed; "
            "run: pentx mandate init --rotate"
        )
    return key


load_mandate_key = load_key


def init_key(
    key_path: Optional[Union[str, Path]] = None,
    *,
    rotate: bool = False,
) -> Path:
    """Create or rotate the local mandate key with ``0600`` permissions."""

    path = resolve_key_path(key_path)
    if path.exists() or path.is_symlink():
        if not rotate:
            raise MandateKeyUnavailable(
                f"mandate key already exists at {path}; "
                "run: pentx mandate init --rotate"
            )
        try:
            info = path.lstat()
        except OSError as exc:
            raise MandateKeyUnavailable(
                f"cannot inspect mandate key at {path}: {exc.strerror or exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise MandateKeyUnavailable(
                f"mandate key path {path} is not a regular file; "
                "remove it manually and run: pentx mandate init"
            )
    parent = path.parent
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink() or not parent.is_dir():
            raise MandateKeyUnavailable(
                f"mandate key directory {parent} is not a directory"
            )
        os.chmod(parent, 0o700)
    except OSError as exc:
        raise MandateKeyUnavailable(
            f"cannot prepare mandate key directory {parent}: {exc.strerror or exc}"
        ) from exc

    key = secrets.token_hex(32)
    fd = -1
    tmp_name: Optional[str] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".mandate-key-", dir=str(parent))
        os.fchmod(fd, KEY_PERMISSIONS)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(key + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
        os.chmod(path, KEY_PERMISSIONS)
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise MandateKeyUnavailable(
            f"cannot write mandate key at {path}: {exc.strerror or exc}"
        ) from exc
    return path


init_mandate_key = init_key


def _coerce_key(key: KeyMaterial) -> bytes:
    if isinstance(key, bytes):
        if not key:
            raise MandateKeyUnavailable("mandate key is empty")
        return key
    if isinstance(key, str):
        if not key:
            raise MandateKeyUnavailable("mandate key is empty")
        return key.encode("utf-8")
    raise MandateKeyUnavailable("mandate key must be a string or bytes")


def _unsigned(payload: Mapping[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in payload.items() if key != "signature"}


def compute_signature(payload: Mapping[str, Any], key: KeyMaterial) -> str:
    """Compute ``hmac-sha256:<hex>`` over canonical unsigned mandate fields."""

    key_bytes = _coerce_key(key)
    body = canonical_json(_unsigned(payload))
    digest = hmac.new(key_bytes, body, hashlib.sha256).hexdigest()
    return SIGNATURE_PREFIX + digest


def sign_mandate(payload: Mapping[str, Any], key: KeyMaterial) -> Dict[str, Any]:
    """Return a signed copy of ``payload`` without mutating the input."""

    if not isinstance(payload, Mapping):
        raise MandateMalformed("mandate payload must be an object")
    unsigned = _unsigned(payload)
    signature = compute_signature(unsigned, key)
    signed = dict(unsigned)
    signed["signature"] = signature
    return signed


def _parse_utc_timestamp(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or not value or value != value.strip():
        raise MandateMalformed(f"{name} must be a UTC ISO-8601 string")
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise MandateMalformed(
            f"{name} must be a UTC ISO-8601 string"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise MandateMalformed(f"{name} must be a UTC ISO-8601 timestamp")
    return parsed.astimezone(timezone.utc)


def _coerce_now(value: Any) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(float(value)):
            raise MandateMalformed("now must be finite")
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        return _parse_utc_timestamp(value, "now")
    raise MandateMalformed("now must be a UTC datetime, timestamp, or ISO string")


def _require_string(
    payload: Mapping[str, Any],
    name: str,
    *,
    min_length: int = 1,
    prefix: str = "",
) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or len(value) < min_length:
        raise MandateMalformed(
            f"mandate field {prefix}{name} must be a string of length >= {min_length}"
        )
    return value


def _require_int(
    value: Any,
    name: str,
    *,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise MandateMalformed(f"mandate field {name} must be an integer")
    if minimum is not None and value < minimum:
        raise MandateMalformed(f"mandate field {name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise MandateMalformed(f"mandate field {name} must be <= {maximum}")
    return value


def _validate_scope_roots(value: Any) -> None:
    if not isinstance(value, list) or not value:
        raise MandateMalformed("mandate field scope_roots must be a non-empty list")
    allowed_keys = frozenset({"value", "mode", "ephemeral", "notes"})
    for index, root in enumerate(value):
        name = f"scope_roots[{index}]"
        if not isinstance(root, Mapping):
            raise MandateMalformed(f"mandate field {name} must be an object")
        unknown = set(root) - allowed_keys
        if unknown:
            raise MandateMalformed(
                f"mandate field {name} has unknown keys: {sorted(unknown)}"
            )
        root_value = root.get("value")
        if not isinstance(root_value, str) or not root_value:
            raise MandateMalformed(f"mandate field {name}.value must be a non-empty string")
        mode = root.get("mode")
        if mode not in SCOPE_MODES:
            raise MandateMalformed(
                f"mandate field {name}.mode must be one of {sorted(SCOPE_MODES)}"
            )
        if "ephemeral" in root and not isinstance(root["ephemeral"], bool):
            raise MandateMalformed(f"mandate field {name}.ephemeral must be a boolean")
        if "notes" in root and not isinstance(root["notes"], str):
            raise MandateMalformed(f"mandate field {name}.notes must be a string")


def _validate_tier_limits(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise MandateMalformed("mandate field tier_limits must be an object")
    allowed_keys = frozenset({"max_tier", "destructive_window"})
    unknown = set(value) - allowed_keys
    if unknown:
        raise MandateMalformed(
            f"mandate field tier_limits has unknown keys: {sorted(unknown)}"
        )
    if "max_tier" not in value:
        raise MandateMalformed("mandate field tier_limits.max_tier is required")
    _require_int(value["max_tier"], "tier_limits.max_tier", minimum=0, maximum=3)
    if "destructive_window" in value:
        window = value["destructive_window"]
        if window is not None:
            _validate_destructive_window_limits(window)


def _validate_destructive_window_limits(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise MandateMalformed(
            "mandate field tier_limits.destructive_window must be an object or null"
        )
    if not value:
        raise MandateMalformed(
            "mandate field tier_limits.destructive_window must not be empty"
        )
    allowed = frozenset(
        {
            "start",
            "end",
            "not_before",
            "expires_at",
            "max_uses",
            "use_limit",
            "max_targets",
            "max_actions",
            "max_ttl_seconds",
            "allowed_themes",
            "required",
            "enabled",
        }
    )
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise MandateMalformed(
            "mandate field tier_limits.destructive_window has unknown keys: "
            f"{unknown}"
        )
    starts: List[datetime] = []
    ends: List[datetime] = []
    for each_name in ("start", "not_before"):
        if each_name in value:
            starts.append(
                _parse_utc_timestamp(
                    value[each_name],
                    f"tier_limits.destructive_window.{each_name}",
                )
            )
    for each_name in ("end", "expires_at"):
        if each_name in value:
            ends.append(
                _parse_utc_timestamp(
                    value[each_name],
                    f"tier_limits.destructive_window.{each_name}",
                )
            )
    if len(starts) == 2 and starts[0] != starts[1]:
        raise MandateMalformed(
            "mandate field tier_limits.destructive_window start and not_before disagree"
        )
    if len(ends) == 2 and ends[0] != ends[1]:
        raise MandateMalformed(
            "mandate field tier_limits.destructive_window end and expires_at disagree"
        )
    if starts and ends and ends[0] <= starts[0]:
        raise MandateMalformed(
            "mandate field tier_limits.destructive_window must end after it starts"
        )
    for each_name in ("max_uses", "use_limit", "max_targets", "max_actions"):
        if each_name in value:
            _require_int(
                value[each_name],
                f"tier_limits.destructive_window.{each_name}",
                minimum=1,
                maximum=100000,
            )
    if "max_uses" in value and "use_limit" in value and value["max_uses"] != value["use_limit"]:
        raise MandateMalformed(
            "mandate field tier_limits.destructive_window max_uses and use_limit disagree"
        )
    if "max_ttl_seconds" in value:
        raw_ttl = value["max_ttl_seconds"]
        if (
            isinstance(raw_ttl, bool)
            or not isinstance(raw_ttl, (int, float))
            or not math.isfinite(float(raw_ttl))
            or float(raw_ttl) <= 0.0
        ):
            raise MandateMalformed(
                "mandate field tier_limits.destructive_window.max_ttl_seconds "
                "must be a positive number"
            )
    if "allowed_themes" in value:
        themes = value["allowed_themes"]
        if not isinstance(themes, list) or not themes:
            raise MandateMalformed(
                "mandate field tier_limits.destructive_window.allowed_themes "
                "must be a non-empty list"
            )
        seen: List[str] = []
        for raw_theme in themes:
            if (
                not isinstance(raw_theme, str)
                or raw_theme == "*"
                or not _WINDOW_THEME_RE.match(raw_theme)
            ):
                raise MandateMalformed(
                    "mandate field tier_limits.destructive_window.allowed_themes "
                    "must contain explicit theme names"
                )
            if raw_theme in seen:
                raise MandateMalformed(
                    "mandate field tier_limits.destructive_window.allowed_themes "
                    "must not contain duplicates"
                )
            seen.append(raw_theme)
    for each_name in ("required", "enabled"):
        if each_name in value and not isinstance(value[each_name], bool):
            raise MandateMalformed(
                f"mandate field tier_limits.destructive_window.{each_name} "
                "must be a boolean"
            )


def _validate_scope_exclusions(value: Any) -> None:
    if not isinstance(value, list):
        raise MandateMalformed("mandate field scope_exclusions must be a list")
    for index, item in enumerate(value):
        if isinstance(item, str):
            if not item.strip():
                raise MandateMalformed(
                    f"mandate field scope_exclusions[{index}] must not be empty"
                )
            continue
        if not isinstance(item, Mapping):
            raise MandateMalformed(
                f"mandate field scope_exclusions[{index}] must be an object or string"
            )
        unknown = sorted(set(item) - {"value", "reason"})
        if unknown:
            raise MandateMalformed(
                f"mandate field scope_exclusions[{index}] has unknown keys: {unknown}"
            )
        _require_string(item, "value", prefix=f"scope_exclusions[{index}].")
        if "reason" in item and not isinstance(item.get("reason"), str):
            raise MandateMalformed(
                f"mandate field scope_exclusions[{index}].reason must be a string"
            )


def _validate_autonomy(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise MandateMalformed("mandate field autonomy must be an object")
    unknown = sorted(set(value) - {"mode", "auto_approval"})
    if unknown:
        raise MandateMalformed(f"mandate field autonomy has unknown keys: {unknown}")
    if "mode" in value:
        mode = value["mode"]
        if not isinstance(mode, str) or mode not in AUTONOMY_MODES:
            raise MandateMalformed(
                "mandate field autonomy.mode must be co_pilot or auto_pilot"
            )
    if "auto_approval" in value:
        flags = value["auto_approval"]
        if not isinstance(flags, Mapping):
            raise MandateMalformed(
                "mandate field autonomy.auto_approval must be an object"
            )
        unknown_flags = sorted(set(flags) - AUTO_APPROVAL_FLAGS)
        if unknown_flags:
            raise MandateMalformed(
                "mandate field autonomy.auto_approval has unknown keys: "
                f"{unknown_flags}"
            )
        for key, flag in flags.items():
            if not isinstance(flag, bool):
                raise MandateMalformed(
                    f"mandate field autonomy.auto_approval.{key} must be a boolean"
                )


def _validate_amendments(value: Any) -> None:
    if not isinstance(value, list):
        raise MandateMalformed("mandate field amendments must be a list")
    required = ("amendment_id", "type", "status", "justification", "diff")
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise MandateMalformed(
                f"mandate field amendments[{index}] must be an object"
            )
        missing = [name for name in required if name not in item]
        if missing:
            raise MandateMalformed(
                f"mandate field amendments[{index}] is missing fields: {missing}"
            )
        for name in ("amendment_id", "type", "status", "justification"):
            if not isinstance(item.get(name), str) or not item.get(name):
                raise MandateMalformed(
                    f"mandate field amendments[{index}].{name} must be a non-empty string"
                )
        if item["type"] not in AMENDMENT_TYPES:
            raise MandateMalformed(
                f"mandate field amendments[{index}].type is unsupported"
            )
        if item["status"] not in AMENDMENT_STATUSES:
            raise MandateMalformed(
                f"mandate field amendments[{index}].status is unsupported"
            )
        if not isinstance(item.get("diff"), Mapping):
            raise MandateMalformed(
                f"mandate field amendments[{index}].diff must be an object"
            )
        try:
            _json_ready(item)
        except MandateMalformed as exc:
            raise MandateMalformed(
                f"mandate field amendments[{index}] is not JSON-serializable: {exc}"
            ) from exc


def _validate_optional_fields(payload: Mapping[str, Any]) -> None:
    if "scope_exclusions" in payload:
        _validate_scope_exclusions(payload["scope_exclusions"])
    if "autonomy" in payload:
        _validate_autonomy(payload["autonomy"])
    if "context" in payload:
        if not isinstance(payload["context"], Mapping):
            raise MandateMalformed("mandate field context must be an object")
        _json_ready(payload["context"])
    if "amendments" in payload:
        _validate_amendments(payload["amendments"])


def _validate_budget(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise MandateMalformed("mandate field budget must be an object")
    allowed_keys = frozenset({"requests", "concurrency", "detection_score_max"})
    unknown = set(value) - allowed_keys
    if unknown:
        raise MandateMalformed(
            f"mandate field budget has unknown keys: {sorted(unknown)}"
        )
    for name in ("requests", "concurrency", "detection_score_max"):
        if name not in value:
            raise MandateMalformed(f"mandate field budget.{name} is required")
    _require_int(value["requests"], "budget.requests", minimum=1)
    _require_int(value["concurrency"], "budget.concurrency", minimum=1)
    score = value["detection_score_max"]
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(float(score))
        or float(score) < 0.0
        or float(score) > 1.0
    ):
        raise MandateMalformed(
            "mandate field budget.detection_score_max must be a number in [0, 1]"
        )


def _validate_hash_field(payload: Mapping[str, Any], name: str) -> str:
    value = _require_string(payload, name)
    suffix = value[len(HASH_PREFIX):] if value.startswith(HASH_PREFIX) else ""
    if not suffix:
        raise MandateMalformed(f"mandate field {name} must start with {HASH_PREFIX}")
    return value


def validate_mandate_payload(payload: Mapping[str, Any]) -> None:
    """Validate the signed mandate payload shape and value constraints."""

    if not isinstance(payload, Mapping):
        raise MandateMalformed("mandate must be a JSON object")
    missing = sorted(REQUIRED_FIELDS - set(payload))
    if missing:
        raise MandateMalformed(f"mandate is missing required fields: {missing}")
    unknown = sorted(set(payload) - ALLOWED_FIELDS)
    if unknown:
        raise MandateMalformed(f"mandate has unknown fields: {unknown}")
    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise MandateMalformed(
            f"unsupported mandate schema_version: {schema_version!r}"
        )
    for name in (
        "mandate_id",
        "mission_id",
        "operator",
        "goal",
        "policy_version",
        "policy_hash",
        "plan_hash",
        "signature",
    ):
        _require_string(payload, name)
    _require_string(payload, "nonce", min_length=16)
    _validate_hash_field(payload, "policy_hash")
    _validate_hash_field(payload, "plan_hash")
    if not payload["signature"].startswith(SIGNATURE_PREFIX):
        raise MandateMalformed(
            f"mandate field signature must start with {SIGNATURE_PREFIX}"
        )
    issued_at = _parse_utc_timestamp(payload["issued_at"], "issued_at")
    expires_at = _parse_utc_timestamp(payload["expires_at"], "expires_at")
    if expires_at <= issued_at:
        raise MandateMalformed("mandate field expires_at must be after issued_at")
    _validate_scope_roots(payload["scope_roots"])
    _validate_tier_limits(payload["tier_limits"])
    _validate_budget(payload["budget"])
    _validate_optional_fields(payload)


def _resolve_verify_key(
    key: Optional[Union[KeyMaterial, Path]],
    key_path: Optional[Union[str, Path]],
) -> bytes:
    if key_path is not None:
        return _coerce_key(load_key(key_path))
    if key is None:
        return _coerce_key(load_key())
    if isinstance(key, Path):
        return _coerce_key(load_key(key))
    return _coerce_key(key)


def _check_expected(label: str, expected: Optional[str], actual: str) -> None:
    if expected is not None and expected != actual:
        raise MandateMismatch(f"mandate {label} does not match the mission")


def verify_mandate(
    mandate_bytes: MandateInput,
    key: Optional[Union[KeyMaterial, Path]] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    policy_hash: Optional[str] = None,
    *,
    expected_mission_id: Optional[str] = None,
    expected_mandate_id: Optional[str] = None,
    expected_nonce: Optional[str] = None,
    mission_id: Optional[str] = None,
    mandate_id: Optional[str] = None,
    nonce: Optional[str] = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    key_path: Optional[Union[str, Path]] = None,
) -> VerifiedMandate:
    """Verify signature, schema, expiry, policy binding, and mission binding."""

    payload = parse_mandate(mandate_bytes)
    missing = sorted(REQUIRED_FIELDS - set(payload))
    if "signature" in missing:
        raise MandateMalformed("mandate is missing required fields: ['signature']")
    signature = payload.get("signature")
    if not isinstance(signature, str) or not signature:
        raise MandateMalformed("mandate field signature must be a non-empty string")
    body = canonical_json(_unsigned(payload))
    key_bytes = _resolve_verify_key(key, key_path)
    expected_signature = SIGNATURE_PREFIX + hmac.new(
        key_bytes, body, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        raise MandateSignatureInvalid("mandate signature is invalid")
    validate_mandate_payload(payload)
    expires_at = _parse_utc_timestamp(payload["expires_at"], "expires_at")
    skew = _require_int(
        clock_skew_seconds, "clock_skew_seconds", minimum=0
    )
    now_dt = _coerce_now(now)
    if now_dt >= expires_at + timedelta(seconds=skew):
        raise MandateExpired(
            f"mandate expired at {payload['expires_at']} "
            f"(clock skew allowance {skew}s)"
        )
    if policy_hash is None or not isinstance(policy_hash, str) or not policy_hash:
        raise MandatePolicyMismatch(
            "active policy hash is required to verify a mandate"
        )
    if not hmac.compare_digest(
        payload["policy_hash"].encode("utf-8"),
        policy_hash.encode("utf-8"),
    ):
        raise MandatePolicyMismatch(
            "mandate policy_hash does not match the active policy"
        )
    expected_mission = (
        expected_mission_id if expected_mission_id is not None else mission_id
    )
    expected_mandate = (
        expected_mandate_id if expected_mandate_id is not None else mandate_id
    )
    expected_nonce_value = (
        expected_nonce if expected_nonce is not None else nonce
    )
    _check_expected("mission_id", expected_mission, payload["mission_id"])
    _check_expected("mandate_id", expected_mandate, payload["mandate_id"])
    _check_expected("nonce", expected_nonce_value, payload["nonce"])
    return VerifiedMandate(
        schema_version=payload["schema_version"],
        mandate_id=payload["mandate_id"],
        mission_id=payload["mission_id"],
        operator=payload["operator"],
        goal=payload["goal"],
        scope_roots=copy.deepcopy(payload["scope_roots"]),
        tier_limits=copy.deepcopy(payload["tier_limits"]),
        budget=copy.deepcopy(payload["budget"]),
        issued_at=payload["issued_at"],
        expires_at=payload["expires_at"],
        nonce=payload["nonce"],
        policy_version=payload["policy_version"],
        policy_hash=payload["policy_hash"],
        plan_hash=payload["plan_hash"],
        signature=signature,
        scope_exclusions=copy.deepcopy(payload.get("scope_exclusions", [])),
        autonomy=copy.deepcopy(payload.get("autonomy", {})),
        context=copy.deepcopy(payload.get("context", {})),
        amendments=copy.deepcopy(payload.get("amendments", [])),
    )


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_scope_roots(value: Any) -> List[Dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, (str, Mapping)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise MandateMalformed("scope_roots must be a list of objects or strings")
    roots: List[Dict[str, Any]] = []
    for item in value:
        if isinstance(item, str):
            roots.append(
                {"value": item, "mode": "active", "ephemeral": False, "notes": ""}
            )
            continue
        if not isinstance(item, Mapping):
            raise MandateMalformed("scope_roots entries must be objects or strings")
        root = {
            "value": item.get("value", item.get("root", item.get("host", ""))),
            "mode": item.get("mode", "active"),
            "ephemeral": bool(item.get("ephemeral", False)),
            "notes": str(item.get("notes", "")),
        }
        roots.append(root)
    return roots


def _normalize_tier_limits(value: Any) -> Dict[str, Any]:
    if value is None:
        return {"max_tier": 2}
    if isinstance(value, int) and not isinstance(value, bool):
        return {"max_tier": value}
    if isinstance(value, Mapping):
        result = dict(value)
        result.setdefault("max_tier", 2)
        return result
    raise MandateMalformed("tier_limits must be an object or integer")


def _normalize_budget(value: Any) -> Dict[str, Any]:
    if value is None:
        return {
            "requests": 200,
            "concurrency": 2,
            "detection_score_max": 0.8,
        }
    if not isinstance(value, Mapping):
        raise MandateMalformed("budget must be an object")
    result = {
        "requests": 200,
        "concurrency": 2,
        "detection_score_max": 0.8,
    }
    result.update(value)
    return result


def _mandate_mapping(payload: Any) -> Dict[str, Any]:
    if isinstance(payload, VerifiedMandate):
        result = {
            "schema_version": payload.schema_version,
            "mandate_id": payload.mandate_id,
            "mission_id": payload.mission_id,
            "operator": payload.operator,
            "goal": payload.goal,
            "scope_roots": copy.deepcopy(payload.scope_roots),
            "tier_limits": copy.deepcopy(payload.tier_limits),
            "budget": copy.deepcopy(payload.budget),
            "issued_at": payload.issued_at,
            "expires_at": payload.expires_at,
            "nonce": payload.nonce,
            "policy_version": payload.policy_version,
            "policy_hash": payload.policy_hash,
            "plan_hash": payload.plan_hash,
            "signature": payload.signature,
        }
        if payload.scope_exclusions:
            result["scope_exclusions"] = copy.deepcopy(payload.scope_exclusions)
        if payload.autonomy:
            result["autonomy"] = copy.deepcopy(payload.autonomy)
        if payload.context:
            result["context"] = copy.deepcopy(payload.context)
        if payload.amendments:
            result["amendments"] = copy.deepcopy(payload.amendments)
        return result
    if not isinstance(payload, Mapping):
        raise MandateMalformed("mandate payload must be an object")
    return dict(payload)


def mandate_to_payload(payload: Any) -> Dict[str, Any]:
    """Return a plain JSON-ready mapping from a mandate payload or VerifiedMandate."""

    return _mandate_mapping(payload)


def _normalize_scope_exclusions(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (str, Mapping)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise MandateMalformed("scope_exclusions must be a list")
    result: List[Any] = []
    for item in value:
        if isinstance(item, str):
            if not item.strip():
                raise MandateMalformed("scope_exclusions entries must not be empty")
            result.append(item.strip())
            continue
        if not isinstance(item, Mapping):
            raise MandateMalformed("scope_exclusions entries must be objects or strings")
        unknown = sorted(set(item) - {"value", "reason"})
        if unknown:
            raise MandateMalformed(
                f"scope_exclusions entry has unknown keys: {unknown}"
            )
        entry = {
            "value": str(item.get("value", "")).strip(),
            "reason": str(item.get("reason", "")),
        }
        if not entry["value"]:
            raise MandateMalformed("scope_exclusions entry value must not be empty")
        result.append(entry)
    return result


def _normalize_autonomy(value: Any) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise MandateMalformed("autonomy must be an object")
    unknown = sorted(set(value) - {"mode", "auto_approval"})
    if unknown:
        raise MandateMalformed(f"autonomy has unknown keys: {unknown}")
    result: Dict[str, Any] = {}
    mode = value.get("mode", "co_pilot")
    if not isinstance(mode, str) or mode not in AUTONOMY_MODES:
        raise MandateMalformed("autonomy.mode must be co_pilot or auto_pilot")
    result["mode"] = mode
    flags = value.get("auto_approval", {})
    if not isinstance(flags, Mapping):
        raise MandateMalformed("autonomy.auto_approval must be an object")
    unknown_flags = sorted(set(flags) - AUTO_APPROVAL_FLAGS)
    if unknown_flags:
        raise MandateMalformed(
            f"autonomy.auto_approval has unknown keys: {unknown_flags}"
        )
    normalized_flags: Dict[str, bool] = {}
    for key in AUTO_APPROVAL_FLAGS:
        flag = flags.get(key, False)
        if not isinstance(flag, bool):
            raise MandateMalformed(
                f"autonomy.auto_approval.{key} must be a boolean"
            )
        normalized_flags[key] = flag
    result["auto_approval"] = normalized_flags
    return result


def create_mandate(
    key: Optional[KeyMaterial] = None,
    *,
    key_path: Optional[Union[str, Path]] = None,
    operator: str = "operator",
    goal: str = "RECON",
    scope_roots: Any = None,
    tier_limits: Any = None,
    budget: Any = None,
    policy_hash: Optional[str] = None,
    policy_version: str = "gate-policy-1.0",
    plan_hash: Optional[str] = None,
    mission_id: Optional[str] = None,
    mandate_id: Optional[str] = None,
    nonce: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    expires_at: Optional[Union[datetime, str, int, float]] = None,
    ttl_seconds: Optional[float] = DEFAULT_TTL_SECONDS,
    scope_exclusions: Any = None,
    autonomy: Any = None,
    context: Any = None,
    amendments: Any = None,
    schema_version: str = SCHEMA_VERSION,
) -> Dict[str, Any]:
    """Create and sign a canonical mandate payload."""

    issued_dt = _coerce_now(now)
    if expires_at is not None:
        if isinstance(expires_at, datetime):
            expires_dt = _coerce_now(expires_at)
        elif isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool):
            expires_dt = _coerce_now(expires_at)
        elif isinstance(expires_at, str):
            expires_dt = _parse_utc_timestamp(expires_at, "expires_at")
        else:
            raise MandateMalformed("expires_at must be a UTC datetime, timestamp, or ISO string")
    else:
        ttl = DEFAULT_TTL_SECONDS if ttl_seconds is None else float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0:
            raise MandateMalformed("ttl_seconds must be greater than zero")
        expires_dt = issued_dt + timedelta(seconds=ttl)
    resolved_mission = str(mission_id or f"msn_{secrets.token_hex(8)}")
    resolved_mandate = str(mandate_id or f"mnd_{secrets.token_hex(8)}")
    resolved_nonce = str(nonce or secrets.token_hex(16))
    roots = _normalize_scope_roots(scope_roots)
    normalized_tiers = _normalize_tier_limits(tier_limits)
    normalized_budget = _normalize_budget(budget)
    normalized_exclusions = _normalize_scope_exclusions(scope_exclusions)
    normalized_autonomy = _normalize_autonomy(autonomy)
    normalized_context = copy.deepcopy(dict(context)) if isinstance(context, Mapping) else {}
    if context is not None and not isinstance(context, Mapping):
        raise MandateMalformed("context must be an object")
    if amendments is None:
        normalized_amendments: List[Any] = []
    elif isinstance(amendments, (list, tuple)):
        normalized_amendments = [_json_ready(copy.deepcopy(item)) for item in amendments]
    else:
        raise MandateMalformed("amendments must be a list")
    if policy_hash is None or str(policy_hash) == "":
        try:
            from risk_gate import compute_policy_hash

            policy_hash = compute_policy_hash()
        except Exception as exc:
            raise MandatePolicyMismatch(
                "policy_hash is required to create a mandate"
            ) from exc
    policy_hash_text = str(policy_hash)
    if not policy_hash_text.startswith(HASH_PREFIX):
        policy_hash_text = HASH_PREFIX + policy_hash_text
    if plan_hash is None or str(plan_hash) == "":
        plan_digest = hashlib.sha256(
            canonical_json(
                {
                    "mission_id": resolved_mission,
                    "goal": str(goal or "RECON").upper(),
                    "scope_roots": roots,
                    "tier_limits": normalized_tiers,
                    "budget": normalized_budget,
                    "policy_version": str(policy_version),
                    "policy_hash": policy_hash_text,
                    "scope_exclusions": normalized_exclusions,
                    "autonomy": normalized_autonomy,
                    "context": normalized_context,
                }
            )
        ).hexdigest()
        plan_hash_text = HASH_PREFIX + plan_digest
    else:
        plan_hash_text = str(plan_hash)
        if not plan_hash_text.startswith(HASH_PREFIX):
            plan_hash_text = HASH_PREFIX + plan_hash_text
    payload = {
        "schema_version": str(schema_version),
        "mandate_id": resolved_mandate,
        "mission_id": resolved_mission,
        "operator": str(operator or ""),
        "goal": str(goal or "").upper(),
        "scope_roots": roots,
        "tier_limits": normalized_tiers,
        "budget": normalized_budget,
        "issued_at": _format_utc(issued_dt),
        "expires_at": _format_utc(expires_dt),
        "nonce": resolved_nonce,
        "policy_version": str(policy_version or ""),
        "policy_hash": policy_hash_text,
        "plan_hash": plan_hash_text,
    }
    if normalized_exclusions:
        payload["scope_exclusions"] = normalized_exclusions
    if normalized_autonomy:
        payload["autonomy"] = normalized_autonomy
    if normalized_context:
        payload["context"] = normalized_context
    if normalized_amendments:
        payload["amendments"] = normalized_amendments
    validate_mandate_payload({**payload, "signature": SIGNATURE_PREFIX + "0" * 64})
    material = key if key is not None else load_key(key_path)
    signed = sign_mandate(payload, material)
    validate_mandate_payload(signed)
    return signed


def save_mandate(
    mandate: Any,
    path: Optional[Union[str, Path]] = None,
) -> Path:
    """Atomically persist a mandate JSON object with ``0600`` permissions."""

    target = resolve_mandate_path(path)
    payload = _mandate_mapping(mandate)
    validate_mandate_payload(payload)
    body = canonical_json(payload) + b"\n"
    parent = target.parent
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink() or not parent.is_dir():
            raise MandateKeyUnavailable(f"mandate directory {parent} is not a directory")
        os.chmod(parent, 0o700)
    except OSError as exc:
        raise MandateKeyUnavailable(
            f"cannot prepare mandate directory {parent}: {exc.strerror or exc}"
        ) from exc
    fd = -1
    tmp_name: Optional[str] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".mandate-", dir=str(parent))
        os.fchmod(fd, MANDATE_PERMISSIONS)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
        tmp_name = None
        os.chmod(target, MANDATE_PERMISSIONS)
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise MandateKeyUnavailable(
            f"cannot write mandate at {target}: {exc.strerror or exc}"
        ) from exc
    return target


def load_mandate(
    path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Load and parse a mandate JSON file without verifying its signature."""

    target = resolve_mandate_path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise MandateMissing(
            f"mandate missing at {target}; run: pentx mandate create --interactive"
        ) from exc
    except (OSError, UnicodeError) as exc:
        raise MandateMalformed(
            f"cannot read mandate at {target}: {exc}"
        ) from exc
    return parse_mandate(text)
