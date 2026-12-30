#!/usr/bin/env python3
"""Findings schema v3: capability inference, evidence integrity, redaction and validation."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Pattern, Sequence, Tuple, Union

SCHEMA_VERSION = 3
LEGACY_SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS = (1, 2, 3)
DEFAULT_ARTIFACT_MAX_CHARS = 8192
ENGAGEMENT_MODES = ("client", "lab", "ctf")
FORBIDDEN_ARTIFACT_CHAIN_FIELDS = (
    "previous_digest",
    "previous_sha256",
    "previous_hash",
    "chain",
    "chain_truncated",
    "chain_hash",
    "chain_index",
    "pruned_count",
)


class EngagementModeError(ValueError):
    """Raised when an engagement mode value is invalid."""


class SchemaVersionError(ValueError):
    """Raised when a finding schema version is invalid or unsupported."""


def _parse_schema_version(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SchemaVersionError(
            f"schema_version must be an integer, got {value!r}"
        )
    if value < 1:
        raise SchemaVersionError(f"schema_version must be >= 1, got {value}")
    if value > SCHEMA_VERSION:
        raise SchemaVersionError(
            f"unsupported future schema_version {value}; "
            f"maximum supported is {SCHEMA_VERSION}"
        )
    return value


def _finding_schema_version(
    finding: Dict[str, Any], *, default: int = 1
) -> int:
    if (
        not isinstance(finding, dict)
        or "schema_version" not in finding
        or finding.get("schema_version") is None
    ):
        return default
    return _parse_schema_version(finding.get("schema_version"))


def _validation_schema_version(
    finding: Any, schema_version: Optional[Any] = None
) -> int:
    versions: List[int] = []
    if isinstance(finding, dict):
        versions.append(
            _finding_schema_version(finding, default=LEGACY_SCHEMA_VERSION)
        )
    if schema_version is not None:
        versions.append(_parse_schema_version(schema_version))
    if not versions:
        return LEGACY_SCHEMA_VERSION
    return max(versions)


def _engagement_mode_state(
    mapping: Any,
) -> Tuple[str, Optional[str]]:
    if not isinstance(mapping, dict) or "engagement_mode" not in mapping:
        return "missing", None
    raw = mapping.get("engagement_mode")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return "missing", None
    try:
        normalized = normalize_engagement_mode(raw)
    except EngagementModeError:
        return "invalid", None
    return "valid", normalized


def _engagement_mode_errors(
    mapping: Any, *, label: str, required: bool
) -> List[str]:
    state, _ = _engagement_mode_state(mapping)
    if state == "missing":
        if required:
            return [
                f"{label}.engagement_mode is required for "
                f"schema_version {SCHEMA_VERSION}"
            ]
        return []
    if state == "invalid":
        return [
            f"{label}.engagement_mode must be one of: "
            + ", ".join(ENGAGEMENT_MODES)
        ]
    return []


def normalize_engagement_mode(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise EngagementModeError("engagement_mode must be a string")
    normalized = value.strip().lower()
    if not normalized:
        return None
    if normalized not in ENGAGEMENT_MODES:
        raise EngagementModeError(
            "engagement_mode must be one of: " + ", ".join(ENGAGEMENT_MODES)
        )
    return normalized


CONFIRMED = "Confirmed"
EXECUTED = "Executed"
COMPENSATED = "Compensated"
SIMULATED = "Simulated"
SUSPENDED = "Suspended"
DENIED = "Denied"
SUSPECTED = "Suspected"

STATUS_REASON_ARTIFACT_MISSING = "evidence_artifact_missing"
STATUS_REASON_ARTIFACT_INVALID = "evidence_artifact_invalid"
STATUS_REASON_PLACEHOLDER = "placeholder_finding"
STATUS_REASON_SIMULATED = "simulated_finding"
STATUS_REASON_INVALID_STATUS = "invalid_status"

EXPLICIT_STATUSES = (
    EXECUTED,
    COMPENSATED,
    SIMULATED,
    SUSPENDED,
    DENIED,
    SUSPECTED,
    CONFIRMED,
)
LEGACY_STATUSES = ("Potential", "Info", "FalsePositive")
ALLOWED_STATUSES = EXPLICIT_STATUSES + LEGACY_STATUSES
STATUSES = EXPLICIT_STATUSES

CONFIDENCE_BY_STATUS = {
    CONFIRMED: 1.0,
    EXECUTED: 0.9,
    COMPENSATED: 0.85,
    SUSPECTED: 0.5,
    "Potential": 0.5,
    SIMULATED: 0.3,
    SUSPENDED: 0.2,
    DENIED: 0.1,
    "Info": 0.1,
    "FalsePositive": 0.0,
}

STATUS_RANK = {
    CONFIRMED: 100,
    EXECUTED: 90,
    COMPENSATED: 85,
    SUSPECTED: 60,
    "Potential": 50,
    SIMULATED: 40,
    SUSPENDED: 30,
    DENIED: 20,
    "Info": 10,
    "FalsePositive": 0,
}
SEVERITY_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}
TIER_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4, "Catastrophic": 5}

CAPABILITY_PATTERNS = (
    ("takeover", ("takeover", "subdomain-takeover")),
    ("rce", ("rce", "command-injection", "command injection", "code-exec", "code_exec", "remote code")),
    ("sqli", ("sqli", "sql-injection", "sql injection", "sqlmap")),
    ("xss", ("xss", "cross-site scripting", "cross site scripting")),
    ("ssrf", ("ssrf", "server-side request", "server side request")),
    ("lfi", ("lfi", "local file inclusion", "path-traversal", "path traversal", "file inclusion")),
    ("auth", ("default-creds", "default creds", "default credential", "default credentials", "credentials", "auth-bypass", "auth bypass", "jwt", "session", "login", "brute")),
    ("secret", ("secret", "api-key", "api key", "exposed-env", "exposed env", ".env", "config", "credential")),
    ("logic", ("idor", "race-condition", "race condition", "business-logic", "business logic", "csrf", "open-redirect", "open redirect", "graphql-introspection")),
    ("network", ("open-port", "open port", "service", "tls", "ssl", "header", "cors", "network", "banner", "dns")),
    ("recon", ("subdomain", "asset", "live host", "tech-detect", "tech detect")),
)

CAPABILITY_EFFECTS = {
    "sqli": ["data_read", "db_access"],
    "xss": ["client_execution", "session_theft"],
    "ssrf": ["internal_network_reach", "metadata_access"],
    "lfi": ["file_read"],
    "rce": ["code_execution", "host_control"],
    "auth": ["session_access"],
    "secret": ["credential_access"],
    "network": ["service_exposure"],
    "logic": ["application_abuse"],
    "takeover": ["asset_control"],
    "recon": ["asset_discovery"],
    "unknown": [],
}

REQUIRED_FIELDS = ("key", "host", "port", "category", "name", "severity", "status", "evidence")
REQUIRED_ARTIFACT_FIELDS = (
    "tool",
    "tool_version",
    "command",
    "target",
    "timestamp",
    "mission_action_id",
    "sha256",
    "content",
    "redaction",
)

REDACTED = "[REDACTED]"
REDACTED_PRIVATE_KEY = "[REDACTED PRIVATE KEY]"

_SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "pass",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "api_key",
    "apikey",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "private_key",
    "client_secret",
    "session",
    "session_id",
    "sessionid",
    "credential",
    "credentials",
}

_RAW_ARTIFACT_KEYS = (
    "raw_output",
    "raw",
    "raw_exchange",
    "http_exchange",
    "content",
    "output",
)
_ARTIFACT_PATH_KEYS = ("artifact_path", "path")
_HASH_KEYS = ("artifact_sha256", "sha256", "hash")
_TIMESTAMP_KEYS = ("timestamp", "captured_at", "collected_at")
_TOOL_KEYS = ("tool", "tool_name")
_TOOL_VERSION_KEYS = ("tool_version", "version")
_COMMAND_KEYS = ("command", "cmd", "request")
_TARGET_KEYS = ("target", "url")
_MISSION_ACTION_KEYS = ("mission_action_id", "mission_action")

_DEFAULT_REDACTIONS: Tuple[Tuple[str, Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
            re.IGNORECASE,
        ),
        REDACTED_PRIVATE_KEY,
    ),
    (
        "authorization_header",
        re.compile(r"(?im)^(\s*(?:proxy-)?authorization\s*:\s*).+$"),
        r"\1" + REDACTED,
    ),
    (
        "cookie_header",
        re.compile(r"(?im)^(\s*(?:set-)?cookie\s*:\s*).+$"),
        r"\1" + REDACTED,
    ),
    (
        "url_credentials",
        re.compile(
            r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,63}://)([^/\s:@]+):([^/\s@]+)@"
        ),
        r"\1" + REDACTED + "@",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}"),
        r"\1 " + REDACTED,
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"),
        REDACTED,
    ),
    (
        "provider_token",
        re.compile(
            r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}\b"
            r"|\bgh[pousr]_[A-Za-z0-9_]{16,}\b"
            r"|\bAKIA[0-9A-Z]{16}\b"
            r"|\bAIza[0-9A-Za-z_-]{35}\b"
            r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
        ),
        REDACTED,
    ),
    (
        "secret_assignment",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_.-])([\"']?[A-Za-z0-9_.-]{0,100}"
            r"(?:password|passwd|pwd|secret|token|api[_-]?key|"
            r"access[_-]?key|client[_-]?secret|session[_-]?id|refresh[_-]?token|"
            r"auth[_-]?token|cookie|credential)[A-Za-z0-9_.-]{0,100}[\"']?)"
            r"(\s*[:=]\s*)(?!\[REDACTED\])"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;&}\]]+)"
        ),
        r"\1\2" + REDACTED,
    ),
)

_PLACEHOLDER_RE = re.compile(
    r"(?:^|[^a-z])(?:placeholder|demo|mock|fake|simulated)(?:[^a-z]|$)",
    re.IGNORECASE,
)


class EvidenceArtifactError(ValueError):
    """Raised when an evidence artifact is invalid."""


class SecretRedactionError(ValueError):
    """Raised when redaction cannot be verified."""


def infer_capability(category: str = "", name: str = "") -> str:
    haystack = f"{name} {category}".strip().lower()
    for capability, patterns in CAPABILITY_PATTERNS:
        if any(pattern in haystack for pattern in patterns):
            return capability
    return "unknown"


def infer_effects(capability: str) -> List[str]:
    return list(CAPABILITY_EFFECTS.get(capability, []))


def _normalize_key_name(value: Any) -> str:
    return str(value).strip().lower().replace("-", "_")


def _is_sensitive_key(value: Any) -> bool:
    key = _normalize_key_name(value)
    if key in _SENSITIVE_KEY_NAMES:
        return True
    return key.endswith(
        (
            "_password",
            "_passwd",
            "_secret",
            "_token",
            "_api_key",
            "_private_key",
            "_cookie",
            "_credential",
            "_credentials",
            "_session_id",
        )
    )


def _load_configured_patterns() -> List[str]:
    patterns: List[str] = []
    raw = os.environ.get("PENTX_REDACTION_PATTERNS", "")
    if raw.strip():
        if raw.lstrip().startswith("["):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list):
                patterns.extend(str(item) for item in parsed if str(item))
            else:
                patterns.extend(line for line in raw.splitlines() if line.strip())
        else:
            patterns.extend(line for line in raw.splitlines() if line.strip())
    path_value = os.environ.get("PENTX_REDACTION_PATTERNS_FILE", "").strip()
    if path_value:
        path = Path(path_value)
        if not path.exists():
            raise SecretRedactionError(f"configured redaction pattern file missing: {path}")
        content = path.read_text(errors="replace")
        if content.lstrip().startswith("["):
            try:
                parsed = json.loads(content)
            except json.JSONDecodeError as exc:
                raise SecretRedactionError("configured redaction pattern file is not valid JSON") from exc
            if not isinstance(parsed, list):
                raise SecretRedactionError("configured redaction pattern file must contain a JSON list")
            patterns.extend(str(item) for item in parsed if str(item))
        else:
            patterns.extend(line for line in content.splitlines() if line.strip())
    return patterns


_SECRET_PREFILTER_RE = re.compile(
    r"private\s+key|authorization|cookie|bearer|basic|://|eyj|sk[-_]|pk[-_]|rk[-_]|"
    r"gh[pousr]_|akia|aiza|xox|password|passwd|pwd|secret|token|api|access|client|"
    r"session|refresh|auth|credential"
)


def _configured_patterns_present() -> bool:
    return bool(
        os.environ.get("PENTX_REDACTION_PATTERNS", "").strip()
        or os.environ.get("PENTX_REDACTION_PATTERNS_FILE", "").strip()
    )


def _compile_patterns(
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> List[Tuple[str, Pattern[str], str]]:
    compiled: List[Tuple[str, Pattern[str], str]] = list(_DEFAULT_REDACTIONS)
    extras: List[Any] = []
    if isinstance(extra_patterns, str):
        extras.append(extra_patterns)
    elif extra_patterns is not None:
        extras.extend(extra_patterns)
    extras.extend(_load_configured_patterns())
    for index, item in enumerate(extras):
        if isinstance(item, re.Pattern):
            regex = item
        else:
            try:
                regex = re.compile(str(item), re.MULTILINE)
            except re.error as exc:
                raise SecretRedactionError(f"invalid redaction pattern: {exc}") from exc
        compiled.append((f"custom_pattern_{index + 1}", regex, REDACTED))
    return compiled


def _applied_patterns_from_match(name: str, regex: Pattern[str], text: str) -> List[str]:
    applied: List[str] = []
    for match in regex.finditer(text):
        snippet = match.group(0)
        if REDACTED in snippet:
            continue
        applied.append(name)
        break
    return applied


def redact_text_with_metadata(
    text: Any,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> Tuple[str, List[str]]:
    value = "" if text is None else str(text)
    applied: List[str] = []
    for name, regex, replacement in _compile_patterns(extra_patterns):
        updated, count = regex.subn(replacement, value)
        if count:
            value = updated
            applied.append(name)
    return value, applied


def redact_text(
    text: Any,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> str:
    redacted, _ = redact_text_with_metadata(text, extra_patterns=extra_patterns)
    return redacted


def find_secret_patterns(
    text: Any,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
    *,
    _configured_checked: bool = False,
) -> List[str]:
    value = "" if text is None else str(text)
    if not value:
        return []
    default_only = (
        extra_patterns is None
        and (_configured_checked or not _configured_patterns_present())
    )
    patterns: Sequence[Tuple[str, Pattern[str], str]]
    if default_only:
        if _SECRET_PREFILTER_RE.search(value.casefold()) is None:
            return []
        patterns = _DEFAULT_REDACTIONS
    else:
        patterns = _compile_patterns(extra_patterns)
    found: List[str] = []
    for name, regex, _ in patterns:
        for match in regex.finditer(value):
            snippet = match.group(0)
            if REDACTED in snippet:
                continue
            if name in ("authorization_header", "cookie_header"):
                separator = ":" if ":" in snippet else "="
                tail = snippet.split(separator, 1)[1].strip() if separator in snippet else ""
                if tail.startswith(REDACTED):
                    continue
            if name == "secret_assignment":
                parts = re.split(r"[:=]", snippet, maxsplit=1)
                if len(parts) == 2 and parts[1].strip().lstrip("\"'").startswith(REDACTED):
                    continue
            found.append(name)
            break
    return found


def contains_secret(
    text: Any,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> bool:
    return bool(find_secret_patterns(text, extra_patterns=extra_patterns))


def _redact_value(
    value: Any,
    extra_patterns: Optional[Union[str, Iterable[Any]]],
    applied: List[str],
) -> Any:
    if isinstance(value, dict):
        output: Dict[Any, Any] = {}
        for key, item in value.items():
            new_key = (
                redact_text(key, extra_patterns=extra_patterns)
                if isinstance(key, str)
                else key
            )
            if _is_sensitive_key(key) and not isinstance(item, (dict, list, tuple)):
                if item not in (None, ""):
                    output[new_key] = REDACTED
                    applied.append(_normalize_key_name(key))
                else:
                    output[new_key] = item
                continue
            output[new_key] = _redact_value(item, extra_patterns, applied)
        return output
    if isinstance(value, list):
        return [_redact_value(item, extra_patterns, applied) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(item, extra_patterns, applied) for item in value)
    if isinstance(value, str):
        redacted, patterns = redact_text_with_metadata(value, extra_patterns=extra_patterns)
        applied.extend(patterns)
        return redacted
    return value


def redact_data(
    value: Any,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> Any:
    applied: List[str] = []
    return _redact_value(value, extra_patterns, applied)


def sha256_hex(content: Union[str, bytes]) -> str:
    raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    return hashlib.sha256(raw).hexdigest()


hash_artifact = sha256_hex


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_hash(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    candidate = value.strip().lower()
    if candidate.startswith("sha256:"):
        candidate = candidate[len("sha256:"):]
    if re.fullmatch(r"[0-9a-f]{64}", candidate):
        return candidate
    return ""


def _is_utc_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return False
    if parsed.tzinfo is None:
        return False
    return parsed.utcoffset() == timezone.utc.utcoffset(parsed)


def _first_value(mapping: Dict[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping:
            value = mapping[key]
            if value not in (None, ""):
                return value
    return None


def _non_empty_text(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value).strip() != ""
    return False


def _valid_command(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple)):
        return bool(value) and all(_non_empty_text(part) for part in value)
    return False


def _raw_bytes(artifact: Dict[str, Any]) -> Optional[bytes]:
    for key in _RAW_ARTIFACT_KEYS:
        if key not in artifact:
            continue
        value = artifact.get(key)
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            return value.encode("utf-8")
        if isinstance(value, (dict, list)):
            return json.dumps(value, sort_keys=True, default=str).encode("utf-8")
        return None
    return None


def _artifact_looks_like_artifact(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    keys = set(value.keys())
    markers = {
        "artifact_sha256",
        "sha256",
        "artifact_path",
        "raw_output",
        "raw",
        "raw_exchange",
        "http_exchange",
        "tool",
        "tool_version",
    }
    return bool(keys & markers)


def _locate_artifact(finding: Dict[str, Any]) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    for field in ("evidence_artifact", "artifact"):
        value = finding.get(field)
        if isinstance(value, dict):
            return field, value
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        nested = evidence.get("artifact")
        if isinstance(nested, dict):
            return "evidence", nested
        if _artifact_looks_like_artifact(evidence):
            return "evidence", evidence
    return None, None


def _resolve_artifact_path(
    raw_path: Any,
    base_dir: Optional[Union[str, Path]] = None,
) -> Path:
    path = Path(str(raw_path))
    if path.is_absolute() or base_dir is None:
        return path
    return Path(base_dir) / path


def artifact_raw_content(artifact: Any) -> Optional[bytes]:
    if not isinstance(artifact, dict):
        return None
    return _raw_bytes(artifact)


def locate_evidence_artifact(
    finding: Dict[str, Any],
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    field, artifact = _locate_artifact(finding)
    return field, copy.deepcopy(artifact) if isinstance(artifact, dict) else None


def strip_artifact_raw(artifact: Dict[str, Any]) -> Dict[str, Any]:
    return {
        key: copy.deepcopy(value)
        for key, value in artifact.items()
        if key not in _RAW_ARTIFACT_KEYS
    }


def validate_evidence_artifact(
    artifact: Any,
    finding: Optional[Dict[str, Any]] = None,
    *,
    base_dir: Optional[Union[str, Path]] = None,
    schema_version: Optional[int] = None,
) -> List[str]:
    errors: List[str] = []
    if not isinstance(artifact, dict):
        return ["evidence artifact must be a dict"]
    finding = finding if isinstance(finding, dict) else {}
    try:
        effective_version = _validation_schema_version(
            finding if isinstance(finding, dict) and finding else None,
            schema_version,
        )
    except SchemaVersionError as exc:
        return [str(exc)]
    for key in FORBIDDEN_ARTIFACT_CHAIN_FIELDS:
        if key in artifact:
            errors.append(f"artifact.{key} is forbidden in evidence artifacts")
    require_mode = effective_version >= SCHEMA_VERSION
    errors.extend(
        _engagement_mode_errors(
            artifact, label="artifact", required=require_mode
        )
    )
    if require_mode and isinstance(finding, dict):
        finding_state, finding_mode = _engagement_mode_state(finding)
        artifact_state, artifact_mode = _engagement_mode_state(artifact)
        if (
            finding_state == "valid"
            and artifact_state == "valid"
            and finding_mode != artifact_mode
        ):
            errors.append(
                "artifact.engagement_mode conflicts with finding.engagement_mode"
            )

    tool = _first_value(artifact, _TOOL_KEYS)
    tool_version = _first_value(artifact, _TOOL_VERSION_KEYS)
    command = _first_value(artifact, _COMMAND_KEYS)
    target = _first_value(artifact, _TARGET_KEYS)
    timestamp = _first_value(artifact, _TIMESTAMP_KEYS)

    if not _non_empty_text(tool):
        errors.append("artifact.tool must be a non-empty string")
    if not _non_empty_text(tool_version):
        errors.append("artifact.tool_version must be a non-empty value")
    if not _valid_command(command):
        errors.append("artifact.command must be a non-empty string or list")
    if not _non_empty_text(target):
        errors.append("artifact.target must be a non-empty string")
    if not _is_utc_timestamp(timestamp):
        errors.append("artifact.timestamp must be an ISO-8601 UTC timestamp")

    mission_id = _non_empty_text(artifact.get("mission_id")) or _non_empty_text(
        artifact.get("mission")
    )
    action_id = _non_empty_text(artifact.get("action_id")) or _non_empty_text(
        artifact.get("action")
    )
    combined_id = _non_empty_text(_first_value(artifact, _MISSION_ACTION_KEYS))
    source_action = finding.get("source_action")
    if not combined_id and not (
        mission_id and (action_id or _non_empty_text(source_action))
    ):
        errors.append("artifact must include mission/action ID")

    redaction = artifact.get("redaction")
    if not isinstance(redaction, dict):
        errors.append("artifact.redaction metadata is required")
    else:
        if redaction.get("applied") is not True:
            errors.append("artifact.redaction.applied must be true")
        patterns = redaction.get("patterns")
        if patterns is not None and not (
            isinstance(patterns, (list, tuple))
            and all(isinstance(item, str) for item in patterns)
        ):
            errors.append("artifact.redaction.patterns must be a list of strings")

    artifact_status = artifact.get("status")
    if isinstance(artifact_status, str):
        normalized_artifact_status = artifact_status.strip().lower()
        if normalized_artifact_status in {"simulated", "suspended", "denied", "placeholder", "demo"}:
            errors.append("artifact status is not confirmable")

    placeholder_flags = ("placeholder", "demo", "mock", "simulated")
    if any(artifact.get(flag) is True for flag in placeholder_flags) or any(
        finding.get(flag) is True for flag in placeholder_flags
    ):
        errors.append("placeholder/demo/simulated artifacts cannot confirm a finding")
    if isinstance(tool, str) and _PLACEHOLDER_RE.search(tool):
        errors.append("placeholder/demo tool cannot confirm a finding")
    if isinstance(source_action, str) and _PLACEHOLDER_RE.search(source_action):
        errors.append("placeholder/demo source action cannot confirm a finding")

    declared_hashes: List[str] = []
    for key in _HASH_KEYS:
        if key not in artifact:
            continue
        value = artifact.get(key)
        if value in (None, ""):
            continue
        normalized = _normalize_hash(value)
        if not normalized:
            errors.append(f"artifact.{key} must be a SHA-256 hex digest")
        else:
            declared_hashes.append(normalized)
    if not declared_hashes:
        errors.append("artifact SHA-256 is required")
    elif len(set(declared_hashes)) > 1:
        errors.append("artifact SHA-256 fields disagree")
    declared_hash = declared_hashes[0] if declared_hashes else ""

    content_candidates: List[bytes] = []
    inline_raw = _raw_bytes(artifact)
    if inline_raw is not None:
        if not inline_raw:
            errors.append("artifact content must not be empty")
        else:
            content_candidates.append(inline_raw)

    path_value = _first_value(artifact, _ARTIFACT_PATH_KEYS)
    if path_value is not None:
        candidate = _resolve_artifact_path(path_value, base_dir)
        if candidate.is_symlink():
            errors.append("artifact path must not be a symlink")
        elif not candidate.exists() or not candidate.is_file():
            errors.append("artifact file is missing")
        else:
            try:
                file_bytes = candidate.read_bytes()
            except OSError:
                errors.append("artifact file cannot be read")
            else:
                if not file_bytes:
                    errors.append("artifact content must not be empty")
                else:
                    content_candidates.append(file_bytes)

    if not content_candidates and inline_raw is None and path_value is None:
        errors.append("artifact content is required")
    elif not content_candidates and inline_raw is None and path_value is not None:
        pass

    if declared_hash:
        for content in content_candidates:
            if sha256_hex(content) != declared_hash:
                errors.append("artifact SHA-256 does not match content")
                break
    return errors


def evidence_artifact_valid(
    artifact: Any,
    finding: Optional[Dict[str, Any]] = None,
    *,
    base_dir: Optional[Union[str, Path]] = None,
    schema_version: Optional[int] = None,
) -> bool:
    return not validate_evidence_artifact(
        artifact,
        finding,
        base_dir=base_dir,
        schema_version=schema_version,
    )


def make_evidence_artifact(
    raw_output: Union[str, bytes],
    *,
    tool: str,
    tool_version: Union[str, int, float],
    command: Union[str, Iterable[Any]],
    target: str,
    mission_id: str = "",
    action_id: str = "",
    mission_action_id: str = "",
    timestamp: Optional[str] = None,
    engagement_mode: Optional[str] = None,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
    artifact_path: Optional[str] = None,
    max_raw_chars: Optional[int] = DEFAULT_ARTIFACT_MAX_CHARS,
) -> Dict[str, Any]:
    normalized_engagement_mode = normalize_engagement_mode(engagement_mode)
    raw_text = (
        raw_output.decode("utf-8", errors="replace")
        if isinstance(raw_output, (bytes, bytearray))
        else str(raw_output)
    )
    redacted_raw, applied = redact_text_with_metadata(
        raw_text, extra_patterns=extra_patterns
    )
    original_length = len(redacted_raw)
    truncated = False
    if max_raw_chars is not None:
        if isinstance(max_raw_chars, bool) or not isinstance(max_raw_chars, int) or max_raw_chars <= 0:
            raise ValueError("max_raw_chars must be a positive integer or None")
        if original_length > max_raw_chars:
            redacted_raw = redacted_raw[:max_raw_chars]
            truncated = True
    digest = sha256_hex(redacted_raw)
    captured = timestamp or utc_now()
    safe_command: Any
    if isinstance(command, str):
        safe_command, command_patterns = redact_text_with_metadata(
            command, extra_patterns=extra_patterns
        )
        applied.extend(command_patterns)
    elif isinstance(command, (list, tuple)):
        safe_command = []
        for part in command:
            redacted_part, part_patterns = redact_text_with_metadata(
                part, extra_patterns=extra_patterns
            )
            safe_command.append(redacted_part)
            applied.extend(part_patterns)
    else:
        safe_command = []
    safe_target, target_patterns = redact_text_with_metadata(
        target, extra_patterns=extra_patterns
    )
    applied.extend(target_patterns)
    artifact: Dict[str, Any] = {
        "artifact_sha256": f"sha256:{digest}",
        "sha256": digest,
        "tool": str(tool),
        "tool_version": str(tool_version),
        "command": safe_command,
        "target": safe_target,
        "timestamp": captured,
        "captured_at": captured,
        "redaction": {"applied": True, "patterns": sorted(set(applied))},
        "raw_output": redacted_raw,
        "output_truncated": truncated,
        "output_original_length": original_length,
        "output_max_chars": max_raw_chars,
    }
    if mission_id:
        artifact["mission_id"] = str(mission_id)
    if action_id:
        artifact["action_id"] = str(action_id)
    if mission_action_id:
        artifact["mission_action_id"] = str(mission_action_id)
    if artifact_path:
        artifact["artifact_path"] = str(artifact_path)
    if normalized_engagement_mode:
        artifact["engagement_mode"] = normalized_engagement_mode
    return artifact


create_evidence_artifact = make_evidence_artifact


def _redact_artifact(
    artifact: Dict[str, Any],
    extra_patterns: Optional[Union[str, Iterable[Any]]],
    applied: List[str],
) -> Dict[str, Any]:
    original_raw = _raw_bytes(artifact)
    original_raw_valid_hash = ""
    if original_raw is not None:
        original_digest = sha256_hex(original_raw)
        declared_values = []
        for key in _HASH_KEYS:
            if artifact.get(key) not in (None, ""):
                normalized = _normalize_hash(artifact.get(key))
                if normalized:
                    declared_values.append((key, normalized))
        if declared_values and all(value == original_digest for _, value in declared_values):
            original_raw_valid_hash = original_digest

    redacted = _redact_value(artifact, extra_patterns, applied)
    if not isinstance(redacted, dict):
        return {}
    if original_raw is not None:
        raw_text = original_raw.decode("utf-8", errors="replace")
        redacted_raw, raw_patterns = redact_text_with_metadata(
            raw_text, extra_patterns=extra_patterns
        )
        applied.extend(raw_patterns)
        for key in _RAW_ARTIFACT_KEYS:
            if key in redacted:
                redacted[key] = redacted_raw
                break
        if original_raw_valid_hash:
            new_digest = sha256_hex(redacted_raw)
            if new_digest != original_raw_valid_hash:
                if "artifact_sha256" in redacted:
                    redacted["artifact_sha256"] = f"sha256:{new_digest}"
                if "sha256" in redacted:
                    redacted["sha256"] = new_digest
                if "hash" in redacted:
                    redacted["hash"] = new_digest
    metadata = redacted.get("redaction")
    if isinstance(metadata, dict):
        existing_patterns = metadata.get("patterns")
        merged_patterns = set(
            existing_patterns
            if isinstance(existing_patterns, (list, tuple))
            and all(isinstance(item, str) for item in existing_patterns)
            else []
        )
        merged_patterns.update(applied)
        if metadata.get("applied") is not False:
            metadata["applied"] = True
            metadata["patterns"] = sorted(merged_patterns)
    return redacted


def _extract_artifact(
    finding: Dict[str, Any],
) -> Tuple[Optional[str], Optional[Dict[str, Any]], Dict[str, Any]]:
    field, artifact = _locate_artifact(finding)
    if field is None or artifact is None:
        return None, None, finding
    out = dict(finding)
    if field == "evidence":
        out["evidence_artifact"] = copy.deepcopy(artifact)
        evidence = out.get("evidence")
        if isinstance(evidence, dict):
            if isinstance(evidence.get("artifact"), dict):
                summary = {
                    key: value
                    for key, value in evidence.items()
                    if key != "artifact"
                }
                out["evidence"] = summary
            elif _artifact_looks_like_artifact(evidence):
                summary = {
                    key: value
                    for key, value in evidence.items()
                    if key not in _RAW_ARTIFACT_KEYS
                }
                out["evidence"] = summary
        return "evidence_artifact", out["evidence_artifact"], out
    return field, artifact, out


def redact_finding(
    finding: Dict[str, Any],
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> Dict[str, Any]:
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")
    applied: List[str] = []
    working = copy.deepcopy(finding)
    field, artifact, working = _extract_artifact(working)
    if artifact is not None and field is not None:
        redacted_artifact = _redact_artifact(artifact, extra_patterns, applied)
        working[field] = redacted_artifact
    existing_marker = working.get("redaction")
    redacted_finding = _redact_value(working, extra_patterns, applied)
    if not isinstance(redacted_finding, dict):
        return {}
    if isinstance(existing_marker, dict) and existing_marker.get("applied") is False:
        redacted_finding["redaction"] = existing_marker
    elif isinstance(redacted_finding.get("redaction"), dict):
        metadata = dict(redacted_finding["redaction"])
        if metadata.get("applied") is not False:
            metadata["applied"] = True
            patterns = metadata.get("patterns")
            merged = set(
                patterns
                if isinstance(patterns, (list, tuple))
                and all(isinstance(item, str) for item in patterns)
                else []
            )
            merged.update(applied)
            metadata["patterns"] = sorted(merged)
        redacted_finding["redaction"] = metadata
    return redacted_finding


def _is_simulated_finding(finding: Dict[str, Any]) -> bool:
    if finding.get("simulated") is True:
        return True
    _, artifact = _locate_artifact(finding)
    if isinstance(artifact, dict):
        if artifact.get("simulated") is True:
            return True
        if str(artifact.get("status", "")).strip().lower() == "simulated":
            return True
    return False


def _is_placeholder_finding(finding: Dict[str, Any]) -> bool:
    if any(finding.get(flag) is True for flag in ("placeholder", "demo", "mock")):
        return True
    _, artifact = _locate_artifact(finding)
    if isinstance(artifact, dict):
        if any(artifact.get(flag) is True for flag in ("placeholder", "demo", "mock")):
            return True
        tool = _first_value(artifact, _TOOL_KEYS)
        if isinstance(tool, str) and _PLACEHOLDER_RE.search(tool):
            return True
    source_action = finding.get("source_action")
    if isinstance(source_action, str) and _PLACEHOLDER_RE.search(source_action):
        return True
    return False


def _downgrade_confidence(finding: Dict[str, Any], status: str) -> None:
    maximum = float(CONFIDENCE_BY_STATUS.get(status, 0.1))
    confidence = finding.get("confidence")
    if confidence is None:
        finding["confidence"] = maximum
        return
    try:
        numeric = float(confidence)
    except (TypeError, ValueError):
        finding["confidence"] = maximum
        return
    if numeric > maximum:
        finding["confidence"] = maximum


def _as_confidence(value: Any, status: str) -> float:
    if value is None or value == "":
        return float(CONFIDENCE_BY_STATUS.get(status, 0.1))
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return float(CONFIDENCE_BY_STATUS.get(status, 0.1))


def normalize_status_detail(
    status: Any,
    finding: Optional[Dict[str, Any]] = None,
    *,
    base_dir: Optional[Union[str, Path]] = None,
    simulated: bool = False,
) -> Tuple[str, str]:
    value = str(status or "")
    finding = finding if isinstance(finding, dict) else {}
    if simulated or _is_simulated_finding(finding):
        if value in (EXECUTED, CONFIRMED):
            return SIMULATED, STATUS_REASON_SIMULATED
    if value == CONFIRMED:
        if _is_placeholder_finding(finding):
            return SUSPECTED, STATUS_REASON_PLACEHOLDER
        _, artifact = _locate_artifact(finding)
        if not isinstance(artifact, dict):
            return SUSPECTED, STATUS_REASON_ARTIFACT_MISSING
        if validate_evidence_artifact(artifact, finding, base_dir=base_dir):
            return SUSPECTED, STATUS_REASON_ARTIFACT_INVALID
    if value not in ALLOWED_STATUSES:
        return SUSPECTED, STATUS_REASON_INVALID_STATUS
    if value == SUSPECTED:
        existing = finding.get("status_reason")
        if isinstance(existing, str) and existing.strip():
            return SUSPECTED, existing
    return value, ""


def normalize_status(
    status: Any,
    finding: Optional[Dict[str, Any]] = None,
    *,
    base_dir: Optional[Union[str, Path]] = None,
    simulated: bool = False,
) -> str:
    return normalize_status_detail(
        status,
        finding,
        base_dir=base_dir,
        simulated=simulated,
    )[0]


def _stored_engagement_mode(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    try:
        return normalize_engagement_mode(value)
    except EngagementModeError:
        return None


def _normalize_mapping_engagement_mode(
    mapping: Dict[str, Any],
) -> Optional[str]:
    if not isinstance(mapping, dict) or "engagement_mode" not in mapping:
        return None
    raw = mapping.get("engagement_mode")
    if raw is None:
        mapping.pop("engagement_mode", None)
        return None
    try:
        normalized = normalize_engagement_mode(raw)
    except EngagementModeError:
        return None
    if normalized is None:
        mapping.pop("engagement_mode", None)
        return None
    if mapping.get("engagement_mode") != normalized:
        mapping["engagement_mode"] = normalized
    return normalized


def _normalize_finding_engagement_mode(
    finding: Dict[str, Any],
) -> Optional[str]:
    raw_root = finding.get("engagement_mode")
    root_invalid = (
        "engagement_mode" in finding
        and raw_root not in (None, "")
        and _stored_engagement_mode(raw_root) is None
    )
    root_mode = _normalize_mapping_engagement_mode(finding)
    _, artifact = _locate_artifact(finding)
    artifact_mode = None
    if isinstance(artifact, dict):
        artifact_mode = _normalize_mapping_engagement_mode(artifact)
    if root_mode is None and not root_invalid and artifact_mode is not None:
        finding["engagement_mode"] = artifact_mode
        return artifact_mode
    return root_mode


def _set_finding_engagement_mode(
    finding: Dict[str, Any], mode: Optional[str]
) -> None:
    if not mode:
        return
    finding["engagement_mode"] = mode
    _, artifact = _locate_artifact(finding)
    if isinstance(artifact, dict):
        artifact["engagement_mode"] = mode


def _merge_engagement_modes(
    left: Dict[str, Any], right: Dict[str, Any]
) -> Optional[str]:
    entries: List[Tuple[str, str]] = []
    for label, finding in (("existing", left), ("incoming", right)):
        root_mode = _stored_engagement_mode(finding.get("engagement_mode"))
        if root_mode is not None:
            entries.append((f"{label}.finding", root_mode))
        _, artifact = _locate_artifact(finding)
        if isinstance(artifact, dict):
            artifact_mode = _stored_engagement_mode(
                artifact.get("engagement_mode")
            )
            if artifact_mode is not None:
                entries.append((f"{label}.artifact", artifact_mode))
    distinct = {mode for _, mode in entries}
    if len(distinct) > 1:
        locations = ", ".join(f"{where}={mode}" for where, mode in entries)
        raise EngagementModeError(
            f"engagement_mode conflict during merge: {locations}"
        )
    return next(iter(distinct), None)


def migrate_finding(
    finding: Dict[str, Any],
    *,
    base_dir: Optional[Union[str, Path]] = None,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> Dict[str, Any]:
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")
    source_version = _finding_schema_version(finding, default=1)
    out = redact_finding(finding, extra_patterns=extra_patterns)
    artifact_field, artifact, out = _extract_artifact(out)
    if isinstance(artifact, dict):
        for key in FORBIDDEN_ARTIFACT_CHAIN_FIELDS:
            if key in artifact:
                raise EvidenceArtifactError(
                    f"artifact.{key} is forbidden in evidence artifacts"
                )
    root_state, root_mode = _engagement_mode_state(out)
    artifact_state, artifact_mode = (
        _engagement_mode_state(artifact)
        if isinstance(artifact, dict)
        else ("missing", None)
    )
    if source_version >= SCHEMA_VERSION:
        if root_state == "missing":
            raise EngagementModeError(
                "finding.engagement_mode is required for "
                f"schema_version {SCHEMA_VERSION}"
            )
        if root_state == "invalid":
            raise EngagementModeError(
                "finding.engagement_mode must be one of: "
                + ", ".join(ENGAGEMENT_MODES)
            )
        if isinstance(artifact, dict):
            if artifact_state == "missing":
                raise EngagementModeError(
                    "artifact.engagement_mode is required for "
                    f"schema_version {SCHEMA_VERSION}"
                )
            if artifact_state == "invalid":
                raise EngagementModeError(
                    "artifact.engagement_mode must be one of: "
                    + ", ".join(ENGAGEMENT_MODES)
                )
            if root_mode != artifact_mode:
                raise EngagementModeError(
                    "engagement_mode conflict within finding: "
                    f"finding={root_mode}, artifact={artifact_mode}"
                )
        target_version = SCHEMA_VERSION
        _normalize_finding_engagement_mode(out)
        _set_finding_engagement_mode(out, root_mode)
    else:
        valid_modes = {
            mode
            for state, mode in (
                (root_state, root_mode),
                (artifact_state, artifact_mode),
            )
            if state == "valid" and mode
        }
        has_invalid_mode = "invalid" in (root_state, artifact_state)
        if valid_modes and not has_invalid_mode and len(valid_modes) == 1:
            target_version = SCHEMA_VERSION
            _normalize_finding_engagement_mode(out)
            _set_finding_engagement_mode(out, next(iter(valid_modes)))
        else:
            target_version = LEGACY_SCHEMA_VERSION
            _normalize_finding_engagement_mode(out)
    out["schema_version"] = target_version

    original_status = str(out.get("status", ""))
    status, status_reason = normalize_status_detail(
        original_status,
        out,
        base_dir=base_dir,
        simulated=out.get("simulated") is True,
    )
    if status != original_status and original_status in CONFIDENCE_BY_STATUS:
        out["confidence"] = _as_confidence(out.get("confidence"), original_status)
        _downgrade_confidence(out, status)
    out["status"] = status
    out["confidence"] = _as_confidence(out.get("confidence"), status)
    if status_reason:
        out["status_reason"] = status_reason
    else:
        out.pop("status_reason", None)

    if not isinstance(out.get("capability"), str) or not out.get("capability"):
        out["capability"] = infer_capability(out.get("category", ""), out.get("name", ""))
    effects = out.get("effects")
    if not isinstance(effects, list):
        effects = infer_effects(out["capability"])
    out["effects"] = list(dict.fromkeys(str(e) for e in effects))
    risk = out.get("risk")
    out["risk"] = risk if isinstance(risk, dict) else None
    if not isinstance(out.get("source_action"), str):
        out["source_action"] = ""
    if not isinstance(out.get("references"), list):
        out["references"] = []
    if not isinstance(out.get("evidence"), dict):
        out["evidence"] = {}
    return out


def validate_finding(
    finding: Dict[str, Any],
    *,
    base_dir: Optional[Union[str, Path]] = None,
) -> List[str]:
    errors: List[str] = []
    if not isinstance(finding, dict):
        return ["finding is not a dict"]
    for field in REQUIRED_FIELDS:
        if field not in finding or finding[field] is None:
            errors.append(f"missing field: {field}")
    schema_version: Optional[int]
    try:
        schema_version = _finding_schema_version(finding, default=1)
    except SchemaVersionError as exc:
        errors.append(str(exc))
        schema_version = None
    if schema_version is not None:
        errors.extend(
            _engagement_mode_errors(
                finding,
                label="finding",
                required=schema_version >= SCHEMA_VERSION,
            )
        )
    confidence = finding.get("confidence")
    if not isinstance(confidence, (int, float)) or not 0.0 <= float(confidence) <= 1.0:
        errors.append("confidence must be within [0, 1]")
    if not isinstance(finding.get("capability"), str) or not finding.get("capability"):
        errors.append("capability must be a non-empty string")
    effects = finding.get("effects")
    if not isinstance(effects, list) or not all(isinstance(e, str) for e in effects):
        errors.append("effects must be a list of strings")
    status = finding.get("status")
    if status not in ALLOWED_STATUSES:
        errors.append(f"status must be one of: {', '.join(ALLOWED_STATUSES)}")
    _, artifact = _locate_artifact(finding)
    if artifact is not None and schema_version is not None:
        artifact_errors = validate_evidence_artifact(
            artifact,
            finding,
            base_dir=base_dir,
            schema_version=schema_version,
        )
        for error in artifact_errors:
            errors.append(f"evidence_artifact: {error}")
    if status == CONFIRMED:
        if artifact is None:
            errors.append("Confirmed finding requires a valid evidence artifact")
        if _is_placeholder_finding(finding):
            errors.append("placeholder/demo finding cannot be Confirmed")
        if _is_simulated_finding(finding):
            errors.append("simulated finding cannot be Confirmed")
    risk = finding.get("risk")
    if risk is not None:
        if not isinstance(risk, dict):
            errors.append("risk must be a dict or null")
        else:
            vector = risk.get("vector")
            if not isinstance(vector, dict):
                errors.append("risk.vector must be a dict")
            else:
                for key in ("v", "i", "s"):
                    value = vector.get(key)
                    if not isinstance(value, (int, float)):
                        errors.append(f"risk.vector.{key} must be numeric")
            if not isinstance(risk.get("composite"), (int, float)):
                errors.append("risk.composite must be numeric")
            if not any(risk.get(k) for k in ("computed_tier", "applied_tier", "tier")):
                errors.append("risk must include a tier")
    return errors


def _cvss(value: Any) -> float:
    try:
        return max(0.0, min(10.0, float(value)))
    except (TypeError, ValueError):
        return 0.0


def _risk_key(risk: Any) -> float:
    if not isinstance(risk, dict):
        return -1.0
    try:
        return float(risk.get("composite") or 0.0)
    except (TypeError, ValueError):
        return -1.0


def _tier_of(risk: Dict[str, Any]) -> str:
    for key in ("applied_tier", "computed_tier", "tier"):
        value = risk.get(key)
        if value:
            return str(value)
    return ""


def _merge_risk(existing: Any, incoming: Any) -> Any:
    if not isinstance(existing, dict):
        return incoming if isinstance(incoming, dict) else None
    if not isinstance(incoming, dict):
        return existing
    existing_score = _risk_key(existing)
    incoming_score = _risk_key(incoming)
    if incoming_score > existing_score:
        return incoming
    if incoming_score < existing_score:
        return existing
    if TIER_RANK.get(_tier_of(incoming), 0) > TIER_RANK.get(_tier_of(existing), 0):
        return incoming
    return existing


def _canonical_impact_label(impact: Any) -> str:
    if not isinstance(impact, dict):
        return "Not-Quantified"
    raw = impact.get("impact_label") or impact.get("label") or ""
    value = str(raw).strip().lower()
    for label in ("Operator-Provided", "Model-Based-Estimate", "Not-Quantified"):
        if value == label.lower():
            return label
    return "Not-Quantified"


def merge_findings(
    existing: Dict[str, Any],
    incoming: Dict[str, Any],
    *,
    base_dir: Optional[Union[str, Path]] = None,
    extra_patterns: Optional[Union[str, Iterable[Any]]] = None,
) -> Dict[str, Any]:
    left = migrate_finding(existing, base_dir=base_dir, extra_patterns=extra_patterns)
    right = migrate_finding(incoming, base_dir=base_dir, extra_patterns=extra_patterns)
    merged_engagement_mode = _merge_engagement_modes(left, right)
    target_version = (
        SCHEMA_VERSION if merged_engagement_mode else LEGACY_SCHEMA_VERSION
    )

    out = dict(left)
    out["schema_version"] = target_version
    _set_finding_engagement_mode(out, merged_engagement_mode)
    left_status = str(left.get("status", ""))
    right_status = str(right.get("status", ""))
    out["status"] = (
        right_status
        if STATUS_RANK.get(right_status, 0) > STATUS_RANK.get(left_status, 0)
        else left_status
    )
    out["severity"] = (
        right["severity"]
        if SEVERITY_RANK.get(right.get("severity", ""), 0) > SEVERITY_RANK.get(left.get("severity", ""), 0)
        else left.get("severity", right.get("severity"))
    )

    for field in ("description", "remediation", "poc_request", "poc_response"):
        if not out.get(field) and right.get(field):
            out[field] = right[field]

    references = list(left.get("references") or [])
    for ref in right.get("references") or []:
        if ref not in references:
            references.append(ref)
    out["references"] = references

    effects = list(left.get("effects") or [])
    for effect in right.get("effects") or []:
        if effect not in effects:
            effects.append(effect)
    out["effects"] = effects

    if out["status"] == CONFIRMED:
        _, left_artifact = _locate_artifact(left)
        _, right_artifact = _locate_artifact(right)
        chosen_artifact = None
        if (
            right_status == CONFIRMED
            and right_artifact is not None
            and not validate_evidence_artifact(right_artifact, right, base_dir=base_dir)
        ):
            chosen_artifact = copy.deepcopy(right_artifact)
        elif (
            left_status == CONFIRMED
            and left_artifact is not None
            and not validate_evidence_artifact(left_artifact, left, base_dir=base_dir)
        ):
            chosen_artifact = copy.deepcopy(left_artifact)
        elif (
            right_artifact is not None
            and not validate_evidence_artifact(right_artifact, right, base_dir=base_dir)
        ):
            chosen_artifact = copy.deepcopy(right_artifact)
        elif (
            left_artifact is not None
            and not validate_evidence_artifact(left_artifact, left, base_dir=base_dir)
        ):
            chosen_artifact = copy.deepcopy(left_artifact)
        if chosen_artifact is not None:
            if merged_engagement_mode:
                chosen_artifact["engagement_mode"] = merged_engagement_mode
            out["evidence_artifact"] = chosen_artifact
            out["schema_version"] = target_version
            out["status"] = normalize_status(
                out["status"], out, base_dir=base_dir
            )
        if out.get("status") == CONFIRMED:
            _, out_artifact = _locate_artifact(out)
            if out_artifact is None or validate_evidence_artifact(
                out_artifact, out, base_dir=base_dir
            ):
                out["status"] = SUSPECTED
    else:
        out["status"] = normalize_status(
            out["status"], out, base_dir=base_dir
        )
    out["confidence"] = max(float(left.get("confidence") or 0.0), float(right.get("confidence") or 0.0))
    if out["status"] != CONFIRMED:
        _downgrade_confidence(out, out["status"])

    out["cvss"] = max(_cvss(left.get("cvss")), _cvss(right.get("cvss")))
    if not out.get("capability"):
        out["capability"] = right.get("capability")
    if not out.get("source_action"):
        out["source_action"] = right.get("source_action")

    evidence = dict(right.get("evidence") or {})
    evidence.update(left.get("evidence") or {})
    out["evidence"] = evidence

    for impact_key in ("business_impact", "impact", "business_context"):
        left_impact = out.get(impact_key)
        right_impact = right.get(impact_key)
        if not left_impact and right_impact:
            out[impact_key] = copy.deepcopy(right_impact)
        elif isinstance(left_impact, dict) and isinstance(right_impact, dict):
            left_label = _canonical_impact_label(left_impact)
            right_label = _canonical_impact_label(right_impact)
            preferred, fallback = (
                (copy.deepcopy(right_impact), left_impact)
                if right_label == "Operator-Provided"
                and left_label != "Operator-Provided"
                else (copy.deepcopy(left_impact), right_impact)
            )
            for key, value in fallback.items():
                preferred.setdefault(key, copy.deepcopy(value))
            out[impact_key] = preferred

    out["risk"] = _merge_risk(left.get("risk"), right.get("risk"))
    if out.get("poc_response"):
        out["poc_response"] = out["poc_response"][:50000]
    if not out.get("timestamp") and right.get("timestamp"):
        out["timestamp"] = right["timestamp"]
    final_status, final_reason = normalize_status_detail(
        out.get("status", ""),
        out,
        base_dir=base_dir,
    )
    if final_reason:
        out["status"] = final_status
        out["status_reason"] = final_reason
        _downgrade_confidence(out, final_status)
    elif final_status == SUSPECTED:
        inherited_reason = str(
            (right.get("status_reason") if right_status == SUSPECTED else "")
            or (left.get("status_reason") if left_status == SUSPECTED else "")
            or ""
        )
        if inherited_reason:
            out["status_reason"] = inherited_reason
        else:
            out.pop("status_reason", None)
    else:
        out["status"] = final_status
        out.pop("status_reason", None)
    _set_finding_engagement_mode(out, merged_engagement_mode)
    out["schema_version"] = target_version
    return out


def merge_many(findings: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        migrated = migrate_finding(finding)
        key = str(migrated.get("key", ""))
        if not key:
            continue
        if key in merged:
            merged[key] = merge_findings(merged[key], migrated)
        else:
            merged[key] = migrated
    return merged
