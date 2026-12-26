#!/usr/bin/env python3
"""Discovery, enrichment, and correlation ingestion for the pentx asset graph."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

import confidence
import findings_schema
from asset_graph import (
    EDGE_DIMENSION_BY_TYPE,
    EDGE_TYPES,
    MAX_LABEL_COUNT,
    MAX_PROVENANCE_ITEMS,
    MAX_SIGNALS_ITEMS,
    MAX_SOURCE_LENGTH,
    MAX_ID_LENGTH,
    NODE_TYPES,
    GraphEdge,
    GraphNode,
)
from graph_events import (
    GraphIntegrityError,
    GraphNotFoundError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    GraphWriteError,
    canonical_json,
    ensure_no_secrets,
    format_timestamp,
    parse_timestamp,
    require_text,
    thaw_json,
    utc_now,
    validate_json_value,
)
from graph_loader import GraphLoader
from pentx_common import PHASE_DIRECTORIES


DEFAULT_ACTOR = "graph-ingest"
LIVE_SOURCE = "recon.live"
LIVE_CONFIDENCE = 0.7
LIVE_TRUST = 0.6
DEFAULT_TRUST = confidence.DEFAULT_TRUST
DEFAULT_SOURCE = "findings"
DELTA_SUMMARY_LIMIT = 100
MAX_PROPERTY_STRING = 512
MAX_TERM_LENGTH = 256
MAX_TERMS = 32
MAX_PATH_LENGTH = 1024

_IDENTITY_KEYS = frozenset(
    {
        "identity",
        "username",
        "user",
        "principal",
        "account",
        "role",
    }
)
_DATA_KEYS = frozenset(
    {
        "data",
        "data_store",
        "database",
        "db",
        "table",
        "bucket",
        "resource",
        "dataset",
        "file",
        "object",
        "collection",
    }
)
_BUSINESS_KEYS = frozenset(
    {
        "business_asset",
        "business_impact",
        "asset",
    }
)
_ENDPOINT_KEYS = ("endpoint", "url", "uri", "route", "path")
_EVIDENCE_ENDPOINT_KEYS = ("endpoint", "url", "uri", "route", "path")
_HTTP_REQUEST_RE = re.compile(
    r"(?im)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/"
)


def _normalize_host(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text:
        return ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.rstrip(".").lower()
    if len(text) > 253:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in text):
        return ""
    if "/" in text or "@" in text:
        return ""
    return text


def _port_value(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        port = value
    elif isinstance(value, float):
        if not value.is_integer():
            return None
        port = int(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            return None
        port = int(text)
    else:
        return None
    if port < 1 or port > 65535:
        return None
    return port


def _clean_text(value: Any, max_length: Optional[int] = None) -> str:
    if value is None:
        return ""
    try:
        text = str(value)
    except Exception:
        return ""
    try:
        text = findings_schema.redact_text(text)
    except Exception:
        text = ""
    cleaned_chars: List[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
        elif code < 32 or code == 127:
            continue
        else:
            cleaned_chars.append(ch)
    text = " ".join("".join(cleaned_chars).split())
    try:
        if findings_schema.find_secret_patterns(text):
            text = findings_schema.REDACTED
    except Exception:
        text = ""
    if max_length is not None and len(text) > max_length:
        text = text[:max_length].rstrip()
    return text


def _safe_text(value: Any, max_length: int = MAX_PROPERTY_STRING) -> str:
    text = _clean_text(value, max_length=max_length)
    if text == findings_schema.REDACTED:
        return ""
    return text


def _normalized_key_name(value: str) -> str:
    return value.strip().lower().replace("-", "_")


def _make_id(prefix: str, parts: Sequence[Any]) -> str:
    values = [str(part) for part in parts]
    candidate = prefix + "".join(f":{part}" for part in values)
    if (
        len(candidate) <= MAX_ID_LENGTH
        and candidate == candidate.strip()
        and all(ord(ch) >= 32 and ord(ch) != 127 for ch in candidate)
    ):
        return candidate
    try:
        digest = hashlib.sha256(canonical_json(values)).hexdigest()[:32]
    except GraphValidationError:
        digest = hashlib.sha256(
            json.dumps(values, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:32]
    return f"{prefix}:{digest}"


def host_node_id(host: str) -> str:
    normalized = _normalize_host(host)
    if not normalized:
        raise ValueError("host is required")
    return _make_id("host", [normalized])


def service_node_id(host: str, port: int) -> str:
    normalized = _normalize_host(host)
    port_value = _port_value(port)
    if not normalized or port_value is None:
        raise ValueError("host and port are required")
    return _make_id("service", [normalized, port_value])


def endpoint_node_id(host: str, port: Optional[int], path: str = "/") -> str:
    normalized = _normalize_host(host)
    if not normalized:
        raise ValueError("host is required")
    normalized_path = _normalize_path(path)
    port_value = _port_value(port) if port is not None else None
    parts: List[Any] = [normalized]
    if port_value is not None:
        parts.append(port_value)
    parts.append(normalized_path)
    return _make_id("endpoint", parts)


def identity_node_id(name: str) -> str:
    value = _safe_text(name, MAX_TERM_LENGTH)
    if not value:
        raise ValueError("identity name is required")
    return _make_id("identity", [value])


def data_node_id(name: str) -> str:
    value = _safe_text(name, MAX_TERM_LENGTH)
    if not value:
        raise ValueError("data name is required")
    return _make_id("data", [value])


def business_asset_node_id(name: str) -> str:
    value = _safe_text(name, MAX_TERM_LENGTH)
    if not value:
        raise ValueError("business asset name is required")
    return _make_id("business_asset", [value])


def finding_node_id(key: str) -> str:
    value = _safe_text(key, 1024)
    if not value:
        raise ValueError("finding key is required")
    return _make_id("finding", [value])


def evidence_node_id(digest: str) -> str:
    value = _normalize_digest(digest)
    if not value:
        raise ValueError("evidence digest is required")
    return f"evidence:{value}"


def edge_id(edge_type: str, from_id: str, to_id: str) -> str:
    base = f"{edge_type}:{from_id}->{to_id}"
    if (
        len(base) <= MAX_ID_LENGTH
        and base == base.strip()
        and all(ord(ch) >= 32 and ord(ch) != 127 for ch in base)
    ):
        return base
    digest = hashlib.sha256(
        canonical_json([edge_type, from_id, to_id])
    ).hexdigest()[:32]
    return f"{edge_type}:{digest}"


def _normalize_digest(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:") :]
    if len(text) == 64 and all(ch in "0123456789abcdef" for ch in text):
        return text
    return ""


def _normalize_path(value: Any) -> str:
    text = _clean_text(value, max_length=MAX_PATH_LENGTH)
    if not text:
        return "/"
    if "?" in text and not text.startswith("/"):
        text = "/" + text
    if "#" in text:
        text = text.split("#", 1)[0]
    if not text:
        return "/"
    if not text.startswith("/"):
        text = "/" + text
    if len(text) > MAX_PATH_LENGTH:
        text = text[:MAX_PATH_LENGTH]
    return text


@dataclass(frozen=True)
class _EndpointSpec:
    host: str
    port: Optional[int]
    scheme: str
    path: str


@dataclass(frozen=True)
class _LiveTarget:
    host: str
    port: Optional[int]
    scheme: str
    path: str
    raw: str


@dataclass(frozen=True)
class _FactMeta:
    confidence: float
    trust: float
    source: str
    observed_at: str
    provenance: Tuple[Mapping[str, Any], ...]
    signals: Tuple[Any, ...]


def _parse_endpoint(
    value: Any,
    *,
    default_host: str = "",
    default_port: Optional[int] = None,
    default_scheme: str = "",
) -> Optional[_EndpointSpec]:
    if value is None:
        return None
    if isinstance(value, Mapping):
        for key in ("url", "endpoint", "uri", "target", "path"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                parsed = _parse_endpoint(
                    candidate,
                    default_host=default_host,
                    default_port=default_port,
                    default_scheme=default_scheme,
                )
                if parsed is not None:
                    return parsed
        return None
    text = _clean_text(value, max_length=2048)
    if not text:
        return None
    base_host = _normalize_host(default_host)
    base_port = _port_value(default_port)
    base_scheme = _clean_scheme(default_scheme)
    if text.startswith("/") and not text.startswith("//"):
        if not base_host:
            return None
        path = _normalize_path(text)
        return _EndpointSpec(
            host=base_host,
            port=base_port,
            scheme=base_scheme,
            path=path,
        )
    candidate = text if "://" in text or text.startswith("//") else f"//{text}"
    try:
        parts = urlsplit(candidate)
        parsed_port = parts.port
    except ValueError:
        return None
    scheme = _clean_scheme(parts.scheme) or base_scheme
    host = _normalize_host(parts.hostname or "") or base_host
    if not host:
        return None
    if parsed_port is not None:
        port = _port_value(parsed_port)
    elif scheme == "https":
        port = 443
    elif scheme == "http":
        port = 80
    else:
        port = base_port
    path_text = parts.path or "/"
    if parts.query:
        path_text = f"{path_text}?{parts.query}"
    path = _normalize_path(path_text)
    return _EndpointSpec(host=host, port=port, scheme=scheme, path=path)


def _clean_scheme(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    if not text:
        return ""
    if len(text) > 32 or not all(ch.isalnum() or ch in "+.-" for ch in text):
        return ""
    return text


def _first_non_empty(value: Any) -> str:
    if isinstance(value, str) and value.strip():
        return value
    return ""


def _extract_endpoint_from_finding(
    clean: Mapping[str, Any],
    *,
    host: str,
    port: Optional[int],
    scheme: str,
) -> Optional[_EndpointSpec]:
    candidates: List[Any] = []
    for key in _ENDPOINT_KEYS:
        candidates.append(clean.get(key))
    evidence = clean.get("evidence")
    if isinstance(evidence, Mapping):
        for key in _EVIDENCE_ENDPOINT_KEYS:
            candidates.append(evidence.get(key))
        verified = evidence.get("httpx_verified")
        if isinstance(verified, Mapping):
            candidates.extend(
                [verified.get("url"), verified.get("target"), verified.get("path")]
            )
    for field_name in ("evidence_artifact", "artifact"):
        artifact = clean.get(field_name)
        if isinstance(artifact, Mapping):
            candidates.extend([artifact.get("url"), artifact.get("target")])
    for candidate in candidates:
        if isinstance(candidate, Mapping):
            parsed = _parse_endpoint(
                candidate,
                default_host=host,
                default_port=port,
                default_scheme=scheme,
            )
            if parsed is not None:
                return parsed
            continue
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        parsed = _parse_endpoint(
            candidate,
            default_host=host,
            default_port=port,
            default_scheme=scheme,
        )
        if parsed is not None:
            return parsed
    poc_request = clean.get("poc_request")
    if isinstance(poc_request, str) and poc_request:
        safe_request = _clean_text(poc_request, max_length=4096)
        match = _HTTP_REQUEST_RE.search(safe_request)
        if match:
            parsed = _parse_endpoint(
                match.group(1),
                default_host=host,
                default_port=port,
                default_scheme=scheme,
            )
            if parsed is not None:
                return parsed
    return None


def _artifact_details(
    clean: Mapping[str, Any],
    finding_key: str,
) -> Dict[str, Any]:
    _, artifact = findings_schema.locate_evidence_artifact(dict(clean))
    digest = ""
    kind = "finding_digest"
    artifact_path = ""
    tool = ""
    action = ""
    observed_at = ""
    unverified = False
    if isinstance(artifact, Mapping):
        raw = findings_schema.artifact_raw_content(dict(artifact))
        if raw is not None:
            digest = findings_schema.sha256_hex(raw)
        if not digest:
            for key in ("artifact_sha256", "sha256", "hash"):
                value = _normalize_digest(artifact.get(key))
                if value:
                    digest = value
                    break
        if digest:
            kind = "artifact"
        else:
            unverified = True
        for key in ("artifact_path", "path"):
            path_value = artifact.get(key)
            if isinstance(path_value, str) and path_value.strip():
                artifact_path = _safe_text(path_value, 512)
                break
        for key in ("tool", "tool_name"):
            tool_value = artifact.get(key)
            if isinstance(tool_value, str) and tool_value.strip():
                tool = _safe_text(tool_value, MAX_SOURCE_LENGTH)
                break
        for key in ("action_id", "action", "mission_action_id"):
            action_value = artifact.get(key)
            if isinstance(action_value, str) and action_value.strip():
                action = _safe_text(action_value, MAX_SOURCE_LENGTH)
                break
        for key in ("timestamp", "captured_at", "collected_at"):
            timestamp_value = artifact.get(key)
            normalized = _try_timestamp(timestamp_value)
            if normalized:
                observed_at = normalized
                break
    if not digest:
        evidence = clean.get("evidence")
        if not isinstance(evidence, Mapping):
            evidence = {}
        try:
            redacted_evidence = findings_schema.redact_data(dict(evidence))
            payload = {"finding_key": finding_key, "evidence": redacted_evidence}
            encoded = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), default=str
            )
            digest = findings_schema.sha256_hex(encoded)
        except Exception:
            digest = findings_schema.sha256_hex(f"{finding_key}:evidence")
    return {
        "digest": digest,
        "kind": kind,
        "artifact_path": artifact_path,
        "tool": tool,
        "action": action,
        "observed_at": observed_at,
        "unverified": unverified,
    }


def _try_timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    try:
        return format_timestamp(parse_timestamp(value))
    except (GraphValidationError, ValueError):
        return ""


def _observe_timestamp(
    clean: Mapping[str, Any],
    artifact_observed_at: str,
    fallback: str,
) -> str:
    candidates: List[Any] = [
        clean.get("observed_at"),
        clean.get("timestamp"),
        clean.get("captured_at"),
    ]
    evidence = clean.get("evidence")
    if isinstance(evidence, Mapping):
        candidates.extend(
            [
                evidence.get("observed_at"),
                evidence.get("timestamp"),
                evidence.get("captured_at"),
            ]
        )
    for candidate in candidates:
        normalized = _try_timestamp(candidate)
        if normalized:
            return normalized
    if artifact_observed_at:
        return artifact_observed_at
    return fallback


def _confidence_value(value: Any, default: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return max(0.0, min(1.0, float(default)))
    number = float(value)
    if not (number == number) or number in (float("inf"), float("-inf")):
        return max(0.0, min(1.0, float(default)))
    return max(0.0, min(1.0, number))


def _float_value(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    number = float(value)
    if not (number == number) or number in (float("inf"), float("-inf")):
        return default
    return number


def _extract_terms(
    clean: Mapping[str, Any],
    wanted: frozenset[str],
    *,
    allow_generic: bool = False,
) -> List[str]:
    values: List[str] = []

    def add_value(raw: Any) -> None:
        if len(values) >= MAX_TERMS:
            return
        if isinstance(raw, bool):
            return
        if isinstance(raw, (int, float)):
            raw = str(raw)
        if not isinstance(raw, str):
            return
        text = _safe_text(raw, MAX_TERM_LENGTH)
        if not text or findings_schema.REDACTED in text:
            return
        if text not in values:
            values.append(text)

    def collect(value: Any, parent_key: str, depth: int) -> None:
        if depth > 6 or len(values) >= MAX_TERMS:
            return
        if isinstance(value, str) or (
            isinstance(value, (int, float)) and not isinstance(value, bool)
        ):
            if parent_key in wanted:
                add_value(value)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                collect(item, parent_key, depth + 1)
            return
        if isinstance(value, Mapping):
            if parent_key in wanted and allow_generic:
                for key in ("name", "id", "identifier", "value"):
                    child = value.get(key)
                    if isinstance(child, (str, int, float)) and not isinstance(child, bool):
                        add_value(child)
            for key, item in value.items():
                if not isinstance(key, str):
                    continue
                normalized = _normalized_key_name(key)
                if normalized in wanted:
                    collect(item, normalized, depth + 1)
                elif isinstance(item, Mapping) or isinstance(item, (list, tuple)):
                    collect(item, "", depth + 1)

    if isinstance(clean, Mapping):
        for key, item in clean.items():
            if not isinstance(key, str):
                continue
            normalized = _normalized_key_name(key)
            if normalized in wanted:
                collect(item, normalized, 0)
            elif isinstance(item, Mapping) or isinstance(item, (list, tuple)):
                collect(item, "", 0)
        for key in ("business_impact",):
            item = clean.get(key)
            if isinstance(item, Mapping):
                collect(item, "", 0)
    return sorted(values)[:MAX_TERMS]


def _extract_effects(clean: Mapping[str, Any], capability: str) -> Tuple[str, ...]:
    raw_effects = clean.get("effects")
    effects: List[str] = []
    if isinstance(raw_effects, (list, tuple)):
        for item in raw_effects:
            if not isinstance(item, str):
                continue
            text = _safe_text(item, 128)
            if text and text not in effects:
                effects.append(text)
    if not effects:
        for item in findings_schema.infer_effects(capability):
            text = _safe_text(item, 128)
            if text and text not in effects:
                effects.append(text)
    return tuple(sorted(effects)[:32])


def _usage_directions(
    capability: str,
    category: str,
    name: str,
    effects: Sequence[str],
    source_action: str,
) -> Tuple[str, ...]:
    haystack = " ".join(
        [
            capability,
            category,
            name,
            source_action,
            " ".join(str(effect) for effect in effects),
        ]
    ).lower()
    reads = False
    writes = False
    if any(
        token in haystack
        for token in (
            "write",
            "modify",
            "update",
            "delete",
            "insert",
            "upload",
            "rce",
            "code_execution",
            "host_control",
            "asset_control",
            "command",
            "execute",
        )
    ):
        writes = True
    if any(
        token in haystack
        for token in (
            "read",
            "select",
            "query",
            "export",
            "disclose",
            "leak",
            "secret",
            "credential",
            "file_read",
            "data_read",
            "db_access",
            "sqli",
            "lfi",
            "ssrf",
            "xss",
            "session_access",
            "auth",
            "logic",
            "takeover",
        )
    ):
        reads = True
    if not reads and not writes:
        reads = True
    directions: List[str] = []
    if reads:
        directions.append("reads")
    if writes:
        directions.append("writes")
    return tuple(sorted(directions))


@dataclass
class _NormalizedFinding:
    finding_id: str
    finding_key: str
    host: str
    port: Optional[int]
    scheme: str
    endpoint: Optional[_EndpointSpec]
    category: str
    name: str
    severity: str
    status: str
    capability: str
    cvss: float
    effects: Tuple[str, ...]
    confidence: float
    trust: float
    source: str
    observed_at: str
    source_action: str
    tool: str
    evidence_digest: str
    evidence_kind: str
    artifact_path: str
    artifact_reference_unverified: bool
    identities: Tuple[str, ...]
    data_terms: Tuple[str, ...]
    business_assets: Tuple[str, ...]
    status_uncertain: bool
    low_confidence: bool


def _normalize_finding(
    raw: Any,
    *,
    fallback_observed_at: str,
) -> Tuple[Optional[_NormalizedFinding], str]:
    if not isinstance(raw, Mapping):
        return None, "not_an_object"
    try:
        clean = findings_schema.redact_finding(copy.deepcopy(dict(raw)))
    except Exception as exc:
        return None, f"redaction_failed:{type(exc).__name__}"
    if not isinstance(clean, dict):
        return None, "redaction_failed"
    host = _normalize_host(clean.get("host"))
    port = _port_value(clean.get("port"))
    scheme = _clean_scheme(clean.get("scheme") or clean.get("protocol"))
    if scheme not in ("http", "https"):
        scheme = ""
    if not scheme:
        if port == 443:
            scheme = "https"
        elif port == 80:
            scheme = "http"
    endpoint = _extract_endpoint_from_finding(
        clean, host=host, port=port, scheme=scheme
    )
    if not host and endpoint is not None:
        host = endpoint.host
    if not host:
        return None, "missing_host"
    category = _safe_text(clean.get("category"), 128) or "unknown"
    name = _safe_text(clean.get("name"), 256) or "finding"
    key_raw = _first_non_empty(clean.get("key"))
    if not key_raw:
        key_raw = f"{host}:{port or 0}:{category}:{name}"
    finding_key = _safe_text(key_raw, 1024)
    if not finding_key:
        return None, "missing_key"
    try:
        finding_id = finding_node_id(finding_key)
    except ValueError:
        return None, "invalid_key"
    raw_status = _safe_text(clean.get("status"), 64)
    status_uncertain = False
    if raw_status in findings_schema.ALLOWED_STATUSES:
        status = raw_status
    else:
        status = findings_schema.SUSPECTED
        status_uncertain = True
    default_confidence = float(
        findings_schema.CONFIDENCE_BY_STATUS.get(status, 0.5)
    )
    confidence = _confidence_value(clean.get("confidence"), default_confidence)
    trust = _confidence_value(clean.get("trust"), DEFAULT_TRUST)
    severity = _safe_text(clean.get("severity"), 64) or "Info"
    capability = _safe_text(clean.get("capability"), 128)
    if not capability:
        capability = findings_schema.infer_capability(category, name)
    if not capability:
        capability = "unknown"
    cvss = max(0.0, min(10.0, _float_value(clean.get("cvss"), 0.0)))
    effects = _extract_effects(clean, capability)
    artifact = _artifact_details(clean, finding_key)
    source_action = _safe_text(clean.get("source_action"), MAX_SOURCE_LENGTH)
    if not source_action:
        source_action = _safe_text(clean.get("action_id"), MAX_SOURCE_LENGTH)
    if not source_action:
        source_action = str(artifact["action"])
    tool = str(artifact["tool"])
    if not tool:
        tool = _safe_text(clean.get("tool"), MAX_SOURCE_LENGTH)
    if not tool:
        tool = _safe_text(clean.get("tool_name"), MAX_SOURCE_LENGTH)
    source = _safe_text(clean.get("source"), MAX_SOURCE_LENGTH)
    if not source:
        source = tool or source_action or DEFAULT_SOURCE
    source = source[:MAX_SOURCE_LENGTH]
    observed_at = _observe_timestamp(
        clean, str(artifact["observed_at"]), fallback_observed_at
    )
    identities = tuple(
        _extract_terms(clean, _IDENTITY_KEYS, allow_generic=True)
    )
    data_terms = tuple(_extract_terms(clean, _DATA_KEYS, allow_generic=True))
    business_assets = tuple(
        _extract_terms(clean, _BUSINESS_KEYS, allow_generic=True)
    )
    low_confidence = confidence < 0.5
    return (
        _NormalizedFinding(
            finding_id=finding_id,
            finding_key=finding_key,
            host=host,
            port=port,
            scheme=scheme,
            endpoint=endpoint,
            category=category,
            name=name,
            severity=severity,
            status=status,
            capability=capability,
            cvss=cvss,
            effects=effects,
            confidence=confidence,
            trust=trust,
            source=source,
            observed_at=observed_at,
            source_action=source_action,
            tool=tool,
            evidence_digest=str(artifact["digest"]),
            evidence_kind=str(artifact["kind"]),
            artifact_path=str(artifact["artifact_path"]),
            artifact_reference_unverified=bool(artifact["unverified"]),
            identities=identities,
            data_terms=data_terms,
            business_assets=business_assets,
            status_uncertain=status_uncertain,
            low_confidence=low_confidence,
        ),
        "",
    )


def _parse_live_line(line: Any) -> Optional[_LiveTarget]:
    if not isinstance(line, str):
        return None
    text = _clean_text(line, max_length=2048)
    if not text or text.startswith("#"):
        return None
    token = text.split()[0] if text.split() else ""
    if not token or token.startswith("#"):
        return None
    if "://" in token:
        parsed = _parse_endpoint(token)
        if parsed is None:
            return None
        return _LiveTarget(
            host=parsed.host,
            port=parsed.port,
            scheme=parsed.scheme,
            path=parsed.path,
            raw=token,
        )
    try:
        parsed_url = urlsplit(f"//{token}")
        parsed_port = parsed_url.port
    except ValueError:
        return None
    host = _normalize_host(parsed_url.hostname or "")
    if not host:
        return None
    port = _port_value(parsed_port) if parsed_port is not None else None
    if parsed_port is not None and port is None:
        return None
    path = ""
    if parsed_url.path and parsed_url.path != "/":
        path = _normalize_path(parsed_url.path)
    elif parsed_url.path == "/":
        path = "/"
    return _LiveTarget(host=host, port=port, scheme="", path=path, raw=token)


def read_live_hosts(out_dir: Any) -> List[str]:
    path = Path(out_dir) / PHASE_DIRECTORIES[1] / "live.txt"
    if not path.exists():
        return []
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return []
    hosts: List[str] = []
    seen: Set[str] = set()
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        token = stripped.split()[0]
        if token not in seen:
            seen.add(token)
            hosts.append(token)
    return hosts


def collect_mission_inputs(out_dir: Any) -> Tuple[List[Dict[str, Any]], List[str]]:
    root = Path(out_dir)
    try:
        from pentx_common import FindingsStore

        dirs = [root / PHASE_DIRECTORIES[phase] for phase in (1, 2, 3, 4)]
        findings = FindingsStore.merge_dirs(dirs)
    except Exception:
        findings = []
    return findings, read_live_hosts(root)


def _canonical_key(value: Any) -> str:
    try:
        return canonical_json(value).decode("utf-8")
    except GraphValidationError:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _sorted_unique_entries(
    entries: Iterable[Any],
    *,
    limit: int,
) -> List[Any]:
    by_key: Dict[str, Any] = {}
    for entry in entries:
        key = _canonical_key(entry)
        if key not in by_key:
            by_key[key] = copy.deepcopy(entry)
    ordered = [by_key[key] for key in sorted(by_key)]
    if len(ordered) > limit:
        ordered = ordered[:limit]
    return ordered


def _add_sorted_unique(
    entries: Iterable[Any],
    entry: Any,
    *,
    limit: int,
) -> List[Any]:
    return _sorted_unique_entries([*entries, entry], limit=limit)


def _latest_timestamp(left: str, right: str) -> str:
    if not left:
        return right
    if not right:
        return left
    try:
        if parse_timestamp(right) > parse_timestamp(left):
            return right
    except GraphValidationError:
        return max(left, right)
    return left


def _merge_properties(
    existing: Mapping[str, Any],
    incoming: Mapping[str, Any],
    *,
    finding_status: bool = False,
) -> Tuple[Dict[str, Any], Optional[Tuple[str, str]]]:
    merged = {key: copy.deepcopy(value) for key, value in existing.items()}
    status_change: Optional[Tuple[str, str]] = None
    for key, value in incoming.items():
        new_value = copy.deepcopy(value)
        if key not in merged:
            merged[key] = new_value
            continue
        old_value = merged[key]
        if finding_status and key == "status":
            old_text = str(old_value)
            new_text = str(new_value)
            if old_text != new_text:
                status_change = (old_text, new_text)
                if findings_schema.STATUS_RANK.get(
                    new_text, 0
                ) > findings_schema.STATUS_RANK.get(old_text, 0):
                    merged[key] = new_value
                continue
            merged[key] = new_value
            continue
        if _canonical_key(old_value) != _canonical_key(new_value):
            if _canonical_key(new_value) < _canonical_key(old_value):
                merged[key] = new_value
        else:
            merged[key] = new_value
    return merged, status_change


@dataclass
class _NodeDraft:
    id: str
    type: str
    confidence: float
    trust: float
    source: str
    labels: List[str]
    properties: Dict[str, Any]
    provenance: List[Any]
    signals: List[Any]
    observed_at: str
    conflict_state: str = "none"


@dataclass
class _EdgeDraft:
    id: str
    from_id: str
    to_id: str
    type: str
    dimension: str
    confidence: float
    trust: float
    source: str
    labels: List[str]
    properties: Dict[str, Any]
    provenance: List[Any]
    signals: List[Any]
    observed_at: str
    conflict_state: str = "none"


class _DraftBuilder:
    def __init__(self) -> None:
        self.nodes: Dict[str, _NodeDraft] = {}
        self.edges: Dict[str, _EdgeDraft] = {}
        self.evidence_targets: Dict[str, Set[str]] = {}
        self.missing_correlations: Set[str] = set()
        self.uncertainties: Set[str] = set()
        self.warnings: Set[str] = set()
        self._finding_statuses: Dict[str, Set[str]] = {}

    def add_warning(self, warning: str) -> None:
        text = _safe_text(warning, 512)
        if text:
            self.warnings.add(text)

    def add_missing_correlation(self, item: str) -> None:
        text = _safe_text(item, 512)
        if text:
            self.missing_correlations.add(text)

    def add_uncertainty(self, item: str) -> None:
        text = _safe_text(item, 512)
        if text:
            self.uncertainties.add(text)

    def add_node(
        self,
        *,
        node_id: str,
        node_type: str,
        confidence: float,
        trust: float,
        source: str,
        observed_at: str,
        labels: Iterable[str] = (),
        properties: Optional[Mapping[str, Any]] = None,
        provenance: Iterable[Any] = (),
        signals: Iterable[Any] = (),
        conflict_state: str = "none",
    ) -> None:
        if node_type not in NODE_TYPES:
            raise GraphValidationError("node type is invalid")
        confidence = max(0.0, min(1.0, float(confidence)))
        trust = max(0.0, min(1.0, float(trust)))
        source = _safe_text(source, MAX_SOURCE_LENGTH) or DEFAULT_SOURCE
        labels_list = sorted(
            {_safe_text(label, 128) for label in labels if _safe_text(label, 128)}
        )[:MAX_LABEL_COUNT]
        props_in = dict(properties or {})
        prov_in = _sorted_unique_entries(
            provenance, limit=MAX_PROVENANCE_ITEMS
        )
        sig_in = _sorted_unique_entries(signals, limit=MAX_SIGNALS_ITEMS)
        existing = self.nodes.get(node_id)
        if existing is None:
            if node_type == "Finding" and "status" in props_in:
                self._finding_statuses.setdefault(node_id, set()).add(
                    str(props_in["status"])
                )
            self.nodes[node_id] = _NodeDraft(
                id=node_id,
                type=node_type,
                confidence=confidence,
                trust=trust,
                source=source,
                labels=labels_list,
                properties=copy.deepcopy(props_in),
                provenance=prov_in,
                signals=sig_in,
                observed_at=observed_at,
                conflict_state=conflict_state,
            )
            return
        if existing.type != node_type:
            raise GraphValidationError("node type cannot change")
        rank_new = (-confidence, -trust, source)
        rank_old = (-existing.confidence, -existing.trust, existing.source)
        if rank_new < rank_old:
            existing.source = source
        existing.confidence = max(existing.confidence, confidence)
        existing.trust = max(existing.trust, trust)
        existing.labels = sorted(set(existing.labels) | set(labels_list))[
            :MAX_LABEL_COUNT
        ]
        existing.properties, status_change = _merge_properties(
            existing.properties,
            props_in,
            finding_status=node_type == "Finding",
        )
        if node_type == "Finding" and "status" in props_in:
            statuses = self._finding_statuses.setdefault(node_id, set())
            statuses.add(str(props_in["status"]))
            statuses.update(
                str(item.get("status"))
                for item in existing.signals
                if isinstance(item, Mapping) and item.get("type") == "finding"
                and item.get("status") is not None
            )
            if len(statuses) > 1:
                existing.conflict_state = "conflict"
            highest = max(
                statuses,
                key=lambda value: findings_schema.STATUS_RANK.get(value, 0),
            )
            existing.properties["status"] = highest
            status_change = None
        existing.provenance = _sorted_unique_entries(
            [*existing.provenance, *prov_in], limit=MAX_PROVENANCE_ITEMS
        )
        existing.signals = _sorted_unique_entries(
            [*existing.signals, *sig_in], limit=MAX_SIGNALS_ITEMS
        )
        existing.observed_at = _latest_timestamp(
            existing.observed_at, observed_at
        )
        if existing.conflict_state == "none" and conflict_state == "conflict":
            existing.conflict_state = "conflict"

    def add_edge(
        self,
        *,
        edge_id_value: str,
        from_id: str,
        to_id: str,
        edge_type: str,
        confidence: float,
        trust: float,
        source: str,
        observed_at: str,
        labels: Iterable[str] = (),
        properties: Optional[Mapping[str, Any]] = None,
        provenance: Iterable[Any] = (),
        signals: Iterable[Any] = (),
        conflict_state: str = "none",
    ) -> None:
        if edge_type not in EDGE_TYPES:
            raise GraphValidationError("edge type is invalid")
        confidence = max(0.0, min(1.0, float(confidence)))
        trust = max(0.0, min(1.0, float(trust)))
        source = _safe_text(source, MAX_SOURCE_LENGTH) or DEFAULT_SOURCE
        dimension = EDGE_DIMENSION_BY_TYPE[edge_type]
        labels_list = sorted(
            {_safe_text(label, 128) for label in labels if _safe_text(label, 128)}
        )[:MAX_LABEL_COUNT]
        props_in = dict(properties or {})
        prov_in = _sorted_unique_entries(
            provenance, limit=MAX_PROVENANCE_ITEMS
        )
        sig_in = _sorted_unique_entries(signals, limit=MAX_SIGNALS_ITEMS)
        existing = self.edges.get(edge_id_value)
        if existing is None:
            self.edges[edge_id_value] = _EdgeDraft(
                id=edge_id_value,
                from_id=from_id,
                to_id=to_id,
                type=edge_type,
                dimension=dimension,
                confidence=confidence,
                trust=trust,
                source=source,
                labels=labels_list,
                properties=copy.deepcopy(props_in),
                provenance=prov_in,
                signals=sig_in,
                observed_at=observed_at,
                conflict_state=conflict_state,
            )
            return
        if (
            existing.from_id != from_id
            or existing.to_id != to_id
            or existing.type != edge_type
        ):
            raise GraphValidationError("edge endpoints or type cannot change")
        rank_new = (-confidence, -trust, source)
        rank_old = (-existing.confidence, -existing.trust, existing.source)
        if rank_new < rank_old:
            existing.source = source
        existing.confidence = max(existing.confidence, confidence)
        existing.trust = max(existing.trust, trust)
        existing.labels = sorted(set(existing.labels) | set(labels_list))[
            :MAX_LABEL_COUNT
        ]
        existing.properties, _ = _merge_properties(
            existing.properties, props_in
        )
        existing.provenance = _sorted_unique_entries(
            [*existing.provenance, *prov_in], limit=MAX_PROVENANCE_ITEMS
        )
        existing.signals = _sorted_unique_entries(
            [*existing.signals, *sig_in], limit=MAX_SIGNALS_ITEMS
        )
        existing.observed_at = _latest_timestamp(
            existing.observed_at, observed_at
        )
        if existing.conflict_state == "none" and conflict_state == "conflict":
            existing.conflict_state = "conflict"

    def add_evidence_target(self, evidence_id_value: str, target_id: str) -> None:
        self.evidence_targets.setdefault(evidence_id_value, set()).add(target_id)

    def finalize(self) -> None:
        for node_id, statuses in self._finding_statuses.items():
            draft = self.nodes.get(node_id)
            if draft is None or draft.type != "Finding":
                continue
            if len(statuses) <= 1:
                continue
            highest = max(
                statuses,
                key=lambda value: findings_schema.STATUS_RANK.get(value, 0),
            )
            draft.properties["status"] = highest
            draft.conflict_state = "conflict"
            conflict_signal = {
                "type": "conflict",
                "field": "status",
                "values": sorted(statuses),
            }
            draft.signals = _add_sorted_unique(
                draft.signals, conflict_signal, limit=MAX_SIGNALS_ITEMS
            )


def _meta_from_finding(item: _NormalizedFinding) -> _FactMeta:
    artifact = f"sha256:{item.evidence_digest}"
    provenance_item: Dict[str, Any] = {
        "source": item.source,
        "finding_key": item.finding_key,
        "artifact": artifact,
    }
    if item.source_action:
        provenance_item["action"] = item.source_action
    if item.tool:
        provenance_item["tool"] = item.tool
    if item.observed_at:
        provenance_item["observed_at"] = item.observed_at
    derived_signal = {
        "type": "derived",
        "source": item.source,
        "finding_key": item.finding_key,
    }
    confidence_signal = confidence.build_confidence_signal(
        item.source,
        item.confidence,
        item.trust,
        item.observed_at,
        artifact=artifact,
    )
    return _FactMeta(
        confidence=item.confidence,
        trust=item.trust,
        source=item.source,
        observed_at=item.observed_at,
        provenance=(provenance_item,),
        signals=(derived_signal, confidence_signal),
    )


def _meta_from_live(target: _LiveTarget, observed_at: str) -> _FactMeta:
    provenance_item: Dict[str, Any] = {"source": LIVE_SOURCE}
    if observed_at:
        provenance_item["observed_at"] = observed_at
    confidence_signal = confidence.build_confidence_signal(
        LIVE_SOURCE,
        LIVE_CONFIDENCE,
        LIVE_TRUST,
        observed_at,
    )
    return _FactMeta(
        confidence=LIVE_CONFIDENCE,
        trust=LIVE_TRUST,
        source=LIVE_SOURCE,
        observed_at=observed_at,
        provenance=(provenance_item,),
        signals=({"type": "live_host", "source": LIVE_SOURCE}, confidence_signal),
    )


def _meta_confidence_signal(meta: _FactMeta) -> Dict[str, Any]:
    for signal in meta.signals:
        if isinstance(signal, Mapping) and signal.get("type") == "confidence_signal":
            return copy.deepcopy(dict(signal))
    return {}


def _artifact_from_provenance(provenance: Iterable[Any]) -> str:
    for item in provenance or ():
        if not isinstance(item, Mapping):
            continue
        for key in ("artifact", "artifact_sha256", "sha256", "digest"):
            value = item.get(key)
            if value:
                return str(value)
    return ""


_CONFIDENCE_MODEL_KEYS = (
    "policy_version",
    "fact_type",
    "confidence",
    "raw_confidence",
    "combined_confidence",
    "conflict_state",
    "conflict_penalty",
    "stale",
    "signal_count",
    "invalid_signals",
    "truncated",
)


def _confidence_model_changed(existing_model: Any, model: Mapping[str, Any]) -> bool:
    if not isinstance(existing_model, Mapping):
        return True
    for key in _CONFIDENCE_MODEL_KEYS:
        old = existing_model.get(key)
        new = model.get(key)
        if key in ("confidence", "raw_confidence", "combined_confidence"):
            try:
                old_number = float(old) if old is not None else None
                new_number = float(new) if new is not None else None
                if (
                    old_number is not None
                    and new_number is not None
                    and abs(old_number - new_number) <= 1e-4
                ):
                    continue
            except (TypeError, ValueError):
                pass
        if old != new:
            return True
    return False


def _confidence_result_for_entity(
    *,
    signals: Iterable[Any],
    fact_type: str,
    source: str,
    confidence_value: float,
    trust: float,
    observed_at: str,
    provenance: Iterable[Any],
    event_time: str,
    conflict_state: str,
    policy: Any = None,
    allow_fallback: bool = True,
) -> Tuple[confidence.ConfidenceResult, List[Any]]:
    raw_signals = copy.deepcopy(list(signals or ()))
    has_confidence_signal = any(
        isinstance(signal, Mapping)
        and signal.get("type") == "confidence_signal"
        for signal in raw_signals
    )
    if allow_fallback and not has_confidence_signal:
        artifact = _artifact_from_provenance(provenance)
        raw_signals.append(
            confidence.build_confidence_signal(
                source,
                confidence_value,
                trust,
                observed_at or event_time,
                artifact=artifact,
            )
        )
    inputs = confidence.extract_confidence_signals(raw_signals)
    result = confidence.compute_confidence(
        inputs,
        fact_type=fact_type,
        now=event_time,
        conflict_state=conflict_state,
        policy=policy,
    )
    return result, raw_signals


def _primary_confidence_fields(
    result: confidence.ConfidenceResult,
    *,
    default_source: str,
    default_trust: float,
) -> Tuple[str, float]:
    if not result.contributions:
        return default_source, default_trust
    primary = max(
        result.contributions,
        key=lambda item: (
            item.effective_confidence,
            item.confidence,
            item.source,
            item.artifact,
        ),
    )
    return primary.source or default_source, primary.trust


def _ensure_host(builder: _DraftBuilder, meta: _FactMeta, host: str) -> str:
    host = _normalize_host(host)
    if not host:
        raise GraphValidationError("host is required")
    node_id = host_node_id(host)
    builder.add_node(
        node_id=node_id,
        node_type="Host",
        confidence=meta.confidence,
        trust=meta.trust,
        source=meta.source,
        observed_at=meta.observed_at,
        properties={"hostname": host},
        provenance=meta.provenance,
        signals=meta.signals,
    )
    return node_id


def _ensure_service(
    builder: _DraftBuilder,
    meta: _FactMeta,
    host: str,
    port: int,
    scheme: str = "",
) -> str:
    host = _normalize_host(host)
    port_value = _port_value(port)
    if not host or port_value is None:
        raise GraphValidationError("host and port are required")
    host_id = _ensure_host(builder, meta, host)
    service_id = service_node_id(host, port_value)
    props: Dict[str, Any] = {"host": host, "port": port_value}
    scheme_value = _clean_scheme(scheme)
    if scheme_value:
        props["protocol"] = scheme_value
    builder.add_node(
        node_id=service_id,
        node_type="Service",
        confidence=meta.confidence,
        trust=meta.trust,
        source=meta.source,
        observed_at=meta.observed_at,
        properties=props,
        provenance=meta.provenance,
        signals=meta.signals,
    )
    builder.add_edge(
        edge_id_value=edge_id("hosts", host_id, service_id),
        from_id=host_id,
        to_id=service_id,
        edge_type="hosts",
        confidence=meta.confidence,
        trust=meta.trust,
        source=meta.source,
        observed_at=meta.observed_at,
        properties={"port": port_value},
        provenance=meta.provenance,
        signals=meta.signals,
    )
    return service_id


def _ensure_endpoint(
    builder: _DraftBuilder,
    meta: _FactMeta,
    endpoint: _EndpointSpec,
) -> str:
    host_id = _ensure_host(builder, meta, endpoint.host)
    service_id: Optional[str] = None
    if endpoint.port is not None:
        service_id = _ensure_service(
            builder, meta, endpoint.host, endpoint.port, endpoint.scheme
        )
    endpoint_id = endpoint_node_id(endpoint.host, endpoint.port, endpoint.path)
    props: Dict[str, Any] = {
        "host": endpoint.host,
        "path": endpoint.path,
    }
    if endpoint.port is not None:
        props["port"] = endpoint.port
    if endpoint.scheme:
        props["scheme"] = endpoint.scheme
    builder.add_node(
        node_id=endpoint_id,
        node_type="Endpoint",
        confidence=meta.confidence,
        trust=meta.trust,
        source=meta.source,
        observed_at=meta.observed_at,
        properties=props,
        provenance=meta.provenance,
        signals=meta.signals,
    )
    if service_id is not None:
        builder.add_edge(
            edge_id_value=edge_id("exposes", service_id, endpoint_id),
            from_id=service_id,
            to_id=endpoint_id,
            edge_type="exposes",
            confidence=meta.confidence,
            trust=meta.trust,
            source=meta.source,
            observed_at=meta.observed_at,
            properties={"path": endpoint.path},
            provenance=meta.provenance,
            signals=meta.signals,
        )
    builder.add_edge(
        edge_id_value=edge_id("resolves_to", endpoint_id, host_id),
        from_id=endpoint_id,
        to_id=host_id,
        edge_type="resolves_to",
        confidence=meta.confidence,
        trust=meta.trust,
        source=meta.source,
        observed_at=meta.observed_at,
        properties={},
        provenance=meta.provenance,
        signals=meta.signals,
    )
    return endpoint_id


def _add_fact_edge(
    builder: _DraftBuilder,
    *,
    from_id: str,
    to_id: str,
    edge_type: str,
    meta: _FactMeta,
    properties: Optional[Mapping[str, Any]] = None,
) -> None:
    builder.add_edge(
        edge_id_value=edge_id(edge_type, from_id, to_id),
        from_id=from_id,
        to_id=to_id,
        edge_type=edge_type,
        confidence=meta.confidence,
        trust=meta.trust,
        source=meta.source,
        observed_at=meta.observed_at,
        properties=properties or {},
        provenance=meta.provenance,
        signals=meta.signals,
    )


def _build_finding_contribution(
    builder: _DraftBuilder,
    item: _NormalizedFinding,
) -> None:
    meta = _meta_from_finding(item)
    host_id = _ensure_host(builder, meta, item.host)
    if item.port is not None:
        _ensure_service(builder, meta, item.host, item.port, item.scheme)
    primary_id = host_id
    if item.endpoint is not None:
        primary_id = _ensure_endpoint(builder, meta, item.endpoint)
    elif item.port is not None:
        primary_id = service_node_id(item.host, item.port)
    finding_props: Dict[str, Any] = {
        "key": item.finding_key,
        "host": item.host,
        "category": item.category,
        "name": item.name,
        "severity": item.severity,
        "status": item.status,
        "capability": item.capability,
        "cvss": item.cvss,
        "effects": list(item.effects),
    }
    if item.port is not None:
        finding_props["port"] = item.port
    finding_prov: Dict[str, Any] = {
        "source": item.source,
        "finding_key": item.finding_key,
        "artifact": f"sha256:{item.evidence_digest}",
    }
    if item.source_action:
        finding_prov["action"] = item.source_action
    if item.tool:
        finding_prov["tool"] = item.tool
    if item.observed_at:
        finding_prov["observed_at"] = item.observed_at
    finding_signal: Dict[str, Any] = {
        "type": "finding",
        "status": item.status,
        "confidence": item.confidence,
        "severity": item.severity,
        "capability": item.capability,
        "category": item.category,
        "source": item.source,
    }
    confidence_signal = _meta_confidence_signal(meta)
    builder.add_node(
        node_id=item.finding_id,
        node_type="Finding",
        confidence=item.confidence,
        trust=item.trust,
        source=item.source,
        observed_at=item.observed_at,
        properties=finding_props,
        provenance=(finding_prov,),
        signals=(finding_signal, confidence_signal),
    )
    _add_fact_edge(
        builder,
        from_id=item.finding_id,
        to_id=primary_id,
        edge_type="observed_on",
        meta=meta,
    )
    evidence_id = evidence_node_id(item.evidence_digest)
    evidence_props: Dict[str, Any] = {
        "sha256": item.evidence_digest,
        "kind": item.evidence_kind,
    }
    if item.tool:
        evidence_props["tool"] = item.tool
    if item.artifact_path:
        evidence_props["artifact_path"] = item.artifact_path
    evidence_prov: Dict[str, Any] = {
        "source": item.source,
        "artifact": f"sha256:{item.evidence_digest}",
    }
    if item.tool:
        evidence_prov["tool"] = item.tool
    if item.source_action:
        evidence_prov["action"] = item.source_action
    evidence_signal = {
        "type": "evidence",
        "source": item.source,
        "sha256": item.evidence_digest,
    }
    builder.add_node(
        node_id=evidence_id,
        node_type="Evidence",
        confidence=item.confidence,
        trust=item.trust,
        source=item.source,
        observed_at=item.observed_at,
        properties=evidence_props,
        provenance=(evidence_prov,),
        signals=(evidence_signal, confidence_signal),
    )
    builder.add_evidence_target(evidence_id, item.finding_id)
    builder.add_evidence_target(evidence_id, primary_id)
    identity_ids: List[str] = []
    for identity in item.identities:
        try:
            identity_id = identity_node_id(identity)
        except ValueError:
            continue
        if identity_id in identity_ids:
            continue
        identity_ids.append(identity_id)
        builder.add_node(
            node_id=identity_id,
            node_type="Identity",
            confidence=item.confidence,
            trust=item.trust,
            source=item.source,
            observed_at=item.observed_at,
            properties={"name": identity},
            provenance=(finding_prov,),
            signals=copy.deepcopy(list(meta.signals)),
        )
        _add_fact_edge(
            builder,
            from_id=identity_id,
            to_id=primary_id,
            edge_type="authenticates",
            meta=meta,
        )
    data_ids: List[str] = []
    for data_term in item.data_terms:
        try:
            data_id = data_node_id(data_term)
        except ValueError:
            continue
        if data_id in data_ids:
            continue
        data_ids.append(data_id)
        builder.add_node(
            node_id=data_id,
            node_type="Data",
            confidence=item.confidence,
            trust=item.trust,
            source=item.source,
            observed_at=item.observed_at,
            properties={"name": data_term},
            provenance=(finding_prov,),
            signals=copy.deepcopy(list(meta.signals)),
        )
        _add_fact_edge(
            builder,
            from_id=item.finding_id,
            to_id=data_id,
            edge_type="observed_on",
            meta=meta,
        )
    directions = _usage_directions(
        item.capability,
        item.category,
        item.name,
        item.effects,
        item.source_action,
    )
    for identity_id in identity_ids:
        for data_id in data_ids:
            for direction in directions:
                _add_fact_edge(
                    builder,
                    from_id=identity_id,
                    to_id=data_id,
                    edge_type=direction,
                    meta=meta,
                )
    for asset in item.business_assets:
        try:
            asset_id = business_asset_node_id(asset)
        except ValueError:
            continue
        builder.add_node(
            node_id=asset_id,
            node_type="BusinessAsset",
            confidence=item.confidence,
            trust=item.trust,
            source=item.source,
            observed_at=item.observed_at,
            properties={"name": asset},
            provenance=(finding_prov,),
            signals=copy.deepcopy(list(meta.signals)),
        )
        _add_fact_edge(
            builder,
            from_id=item.finding_id,
            to_id=asset_id,
            edge_type="impacts",
            meta=meta,
        )
    effective_port = item.port
    if effective_port is None and item.endpoint is not None:
        effective_port = item.endpoint.port
    if item.endpoint is None:
        builder.add_missing_correlation(f"{item.finding_id}:endpoint")
    if effective_port is None:
        builder.add_missing_correlation(f"{item.finding_id}:service")
    if not identity_ids:
        builder.add_missing_correlation(f"{item.finding_id}:identity")
    if not data_ids:
        builder.add_missing_correlation(f"{item.finding_id}:data")
    if item.status_uncertain or item.status not in (
        findings_schema.CONFIRMED,
        findings_schema.EXECUTED,
    ):
        builder.add_uncertainty(f"{item.finding_id}:status={item.status}")
    if item.low_confidence:
        builder.add_uncertainty(
            f"{item.finding_id}:low_confidence={item.confidence:.2f}"
        )
    if item.artifact_reference_unverified:
        builder.add_uncertainty(
            f"{item.finding_id}:artifact_reference_unverified"
        )


def _build_live_contribution(
    builder: _DraftBuilder,
    target: _LiveTarget,
    observed_at: str,
) -> None:
    meta = _meta_from_live(target, observed_at)
    _ensure_host(builder, meta, target.host)
    if target.port is not None or target.scheme or target.path:
        endpoint = _EndpointSpec(
            host=target.host,
            port=target.port,
            scheme=target.scheme,
            path=target.path or "/",
        )
        _ensure_endpoint(builder, meta, endpoint)


@dataclass
class GraphDelta:
    mission_id: str
    started_version: int
    ending_version: int
    new_node_ids: List[str] = field(default_factory=list)
    updated_node_ids: List[str] = field(default_factory=list)
    new_edge_ids: List[str] = field(default_factory=list)
    updated_edge_ids: List[str] = field(default_factory=list)
    new_evidence_ids: List[str] = field(default_factory=list)
    new_finding_ids: List[str] = field(default_factory=list)
    evidence_links_added: List[Dict[str, str]] = field(default_factory=list)
    missing_correlations: List[str] = field(default_factory=list)
    uncertainties: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    skipped_findings: List[str] = field(default_factory=list)
    snapshot: Optional[Dict[str, Any]] = None

    @property
    def events_appended(self) -> int:
        return max(0, int(self.ending_version) - int(self.started_version))

    @property
    def changed(self) -> bool:
        return self.events_appended > 0 or bool(self.evidence_links_added)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "started_version": self.started_version,
            "ending_version": self.ending_version,
            "graph_version": self.ending_version,
            "events_appended": self.events_appended,
            "changed": self.changed,
            "new_node_ids": list(self.new_node_ids),
            "updated_node_ids": list(self.updated_node_ids),
            "new_edge_ids": list(self.new_edge_ids),
            "updated_edge_ids": list(self.updated_edge_ids),
            "new_evidence_ids": list(self.new_evidence_ids),
            "new_finding_ids": list(self.new_finding_ids),
            "evidence_links_added": copy.deepcopy(self.evidence_links_added),
            "missing_correlations": list(self.missing_correlations),
            "uncertainties": list(self.uncertainties),
            "warnings": list(self.warnings),
            "skipped_findings": list(self.skipped_findings),
            "snapshot": copy.deepcopy(self.snapshot),
        }

    def summary(self, limit: int = DELTA_SUMMARY_LIMIT) -> Dict[str, Any]:
        capped = max(1, int(limit))
        links = [
            f"{item.get('evidence_id', '')}->{item.get('node_id', '')}"
            for item in self.evidence_links_added
        ]
        return {
            "changed": self.changed,
            "events_appended": self.events_appended,
            "started_version": self.started_version,
            "ending_version": self.ending_version,
            "graph_version": self.ending_version,
            "new_nodes": len(self.new_node_ids),
            "updated_nodes": len(self.updated_node_ids),
            "new_edges": len(self.new_edge_ids),
            "updated_edges": len(self.updated_edge_ids),
            "new_evidence": len(self.new_evidence_ids),
            "new_findings": len(self.new_finding_ids),
            "evidence_links_added": len(self.evidence_links_added),
            "new_node_ids": list(self.new_node_ids[:capped]),
            "updated_node_ids": list(self.updated_node_ids[:capped]),
            "new_edge_ids": list(self.new_edge_ids[:capped]),
            "updated_edge_ids": list(self.updated_edge_ids[:capped]),
            "new_evidence_ids": list(self.new_evidence_ids[:capped]),
            "new_finding_ids": list(self.new_finding_ids[:capped]),
            "evidence_links_added_ids": links[:capped],
            "missing_correlations": list(self.missing_correlations[:capped]),
            "uncertainties": list(self.uncertainties[:capped]),
            "warnings": list(self.warnings[:capped]),
            "skipped_findings": list(self.skipped_findings[:capped]),
            "snapshot": copy.deepcopy(self.snapshot),
        }


class GraphIngestor:
    def __init__(
        self,
        loader: GraphLoader,
        *,
        actor: str = DEFAULT_ACTOR,
        clock: Optional[Callable[[], str]] = None,
    ):
        if not isinstance(loader, GraphLoader):
            raise GraphValidationError("loader must be a GraphLoader")
        self.loader = loader
        self.actor = _safe_text(actor, 128) or DEFAULT_ACTOR
        self.clock = clock or utc_now
        self.last_delta: Optional[GraphDelta] = None
        self.last_invalidation: Optional[Dict[str, Any]] = None

    @property
    def mission_id(self) -> str:
        return self.loader.mission_id

    @property
    def graph(self) -> Any:
        return self.loader.graph

    def ensure_loaded(self) -> Any:
        if not self.loader.loaded:
            self.loader.load()
        return self.loader.graph

    def write_snapshot(self) -> Dict[str, Any]:
        self.ensure_loaded()
        return self.loader.write_snapshot()

    def compact(self, *, reason: str = "explicit") -> Dict[str, Any]:
        self.ensure_loaded()
        return self.loader.compact(reason=reason)

    def maybe_compact(self, *, reason: str = "threshold") -> Dict[str, Any]:
        self.ensure_loaded()
        return self.loader.maybe_compact(reason=reason)

    def ingest_findings(
        self,
        findings: Iterable[Any],
        *,
        observed_at: Optional[str] = None,
        timestamp: Optional[str] = None,
        snapshot: bool = False,
    ) -> GraphDelta:
        return self.sync(
            findings=findings,
            observed_at=observed_at,
            timestamp=timestamp,
            snapshot=snapshot,
        )

    def ingest_live_hosts(
        self,
        live_hosts: Iterable[Any],
        *,
        observed_at: Optional[str] = None,
        timestamp: Optional[str] = None,
        snapshot: bool = False,
    ) -> GraphDelta:
        return self.sync(
            live_hosts=live_hosts,
            observed_at=observed_at,
            timestamp=timestamp,
            snapshot=snapshot,
        )

    def _sync_clock(self, timestamp: Optional[str]) -> str:
        if timestamp in (None, ""):
            raw = self.clock()
        else:
            raw = timestamp
        return format_timestamp(parse_timestamp(raw, "timestamp"))

    def _normalize_observed(
        self, observed_at: Optional[str], fallback: str
    ) -> str:
        if observed_at in (None, ""):
            return fallback
        normalized = _try_timestamp(observed_at)
        return normalized or fallback

    def sync(
        self,
        findings: Iterable[Any] = (),
        live_hosts: Iterable[Any] = (),
        *,
        observed_at: Optional[str] = None,
        timestamp: Optional[str] = None,
        snapshot: bool = False,
    ) -> GraphDelta:
        self.ensure_loaded()
        graph = self.graph
        if graph.read_only:
            reason = graph.read_only_reason or "graph is read-only"
            if "Integrity-Error" not in reason:
                reason = f"Integrity-Error: {reason}"
            raise GraphReadOnlyError(reason)
        started_version = int(graph.graph_version)
        event_time = self._sync_clock(timestamp)
        fallback_observed = self._normalize_observed(observed_at, event_time)
        builder = _DraftBuilder()
        skipped_findings: List[str] = []
        warnings: List[str] = []
        normalized_findings: List[_NormalizedFinding] = []
        if findings is not None:
            if isinstance(findings, Mapping):
                raw_findings: Iterable[Any] = [findings]
            elif isinstance(findings, (str, bytes)):
                raw_findings = []
            else:
                raw_findings = findings
            for index, raw in enumerate(raw_findings):
                try:
                    item, reason = _normalize_finding(
                        raw, fallback_observed_at=fallback_observed
                    )
                except Exception as exc:
                    item = None
                    reason = f"normalization_failed:{type(exc).__name__}"
                if item is None:
                    skipped_findings.append(
                        _safe_text(
                            f"finding_skipped:{index}:{reason or 'invalid'}",
                            512,
                        )
                    )
                    continue
                normalized_findings.append(item)
        normalized_findings.sort(
            key=lambda item: (
                item.finding_id,
                item.finding_key,
                item.source,
                item.observed_at,
            )
        )
        live_targets: List[_LiveTarget] = []
        seen_live: Set[Tuple[str, Optional[int], str, str]] = set()
        if live_hosts is not None:
            if isinstance(live_hosts, str):
                raw_live: Iterable[Any] = [live_hosts]
            else:
                raw_live = live_hosts
            for index, line in enumerate(raw_live):
                target = _parse_live_line(line)
                if target is None:
                    warnings.append(
                        _safe_text(f"live_host_line_skipped:{index}", 512)
                    )
                    continue
                live_key = (
                    target.host,
                    target.port,
                    target.scheme,
                    target.path,
                )
                if live_key in seen_live:
                    continue
                seen_live.add(live_key)
                live_targets.append(target)
        live_targets.sort(
            key=lambda item: (
                item.host,
                item.port if item.port is not None else 0,
                item.scheme,
                item.path,
            )
        )
        for target in live_targets:
            _build_live_contribution(builder, target, fallback_observed)
        for item in normalized_findings:
            _build_finding_contribution(builder, item)
        builder.finalize()
        packages = self._plan_actions(
            builder,
            graph,
            event_time,
            warnings,
        )
        self._preflight(packages, event_time, graph)
        delta = GraphDelta(
            mission_id=self.mission_id,
            started_version=started_version,
            ending_version=started_version,
            missing_correlations=sorted(builder.missing_correlations),
            uncertainties=sorted(builder.uncertainties),
            warnings=sorted(set(warnings) | set(builder.warnings)),
            skipped_findings=sorted(
                {item for item in skipped_findings if item}
            ),
        )
        for package in packages:
            next_version = int(self.graph.graph_version) + 1
            event_type = str(package["event_type"])
            event_id = f"ingest:{next_version}:{event_type}"
            self.loader.append_event(
                event_type,
                package["payload"],
                actor=self.actor,
                event_id=event_id,
                timestamp=event_time,
            )
            delta.ending_version = int(self.graph.graph_version)
            kind = package["kind"]
            node_id = str(package["id"])
            if kind == "new_node":
                delta.new_node_ids.append(node_id)
                if package.get("node_type") == "Evidence":
                    delta.new_evidence_ids.append(node_id)
                if package.get("node_type") == "Finding":
                    delta.new_finding_ids.append(node_id)
            elif kind == "updated_node":
                delta.updated_node_ids.append(node_id)
            elif kind == "new_edge":
                delta.new_edge_ids.append(node_id)
            elif kind == "updated_edge":
                delta.updated_edge_ids.append(node_id)
            elif kind == "evidence_link":
                delta.evidence_links_added.append(
                    {
                        "evidence_id": str(package["evidence_id"]),
                        "node_id": str(package["target_id"]),
                    }
                )
        delta.ending_version = int(self.graph.graph_version)
        if snapshot:
            delta.snapshot = self.write_snapshot()
        self.last_delta = delta
        return delta

    def _ensure_writable_graph(self) -> Any:
        graph = self.ensure_loaded()
        if graph.read_only:
            reason = graph.read_only_reason or "graph is read-only"
            if "Integrity-Error" not in reason:
                reason = f"Integrity-Error: {reason}"
            raise GraphReadOnlyError(reason)
        return graph

    def _append_raw_event(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        event_time: str,
        *,
        prefix: str,
    ) -> int:
        validate_json_value(payload)
        ensure_no_secrets(payload)
        next_version = int(self.graph.graph_version) + 1
        event_id = f"{prefix}:{next_version}:{event_type}"
        self.loader.append_event(
            event_type,
            dict(payload),
            actor=self.actor,
            event_id=event_id,
            timestamp=event_time,
        )
        return int(self.graph.graph_version)

    def _confidence_update_for_entity(
        self,
        entity: Any,
        *,
        is_edge: bool,
        event_time: str,
        policy: Any = None,
        signals: Optional[Sequence[Any]] = None,
        allow_fallback: bool = True,
    ) -> Tuple[Optional[Dict[str, Any]], confidence.ConfidenceResult, List[Any]]:
        existing_signals = thaw_json(entity.signals)
        if not isinstance(existing_signals, list):
            existing_signals = []
        if signals is None:
            base_signals = existing_signals
        else:
            base_signals = list(signals)
        existing_props = thaw_json(entity.properties)
        if not isinstance(existing_props, dict):
            existing_props = {}
        merged_observed = entity.observed_at or event_time
        result, merged_signals = _confidence_result_for_entity(
            signals=base_signals,
            fact_type=entity.type,
            source=entity.source,
            confidence_value=entity.confidence,
            trust=entity.trust,
            observed_at=merged_observed,
            provenance=thaw_json(entity.provenance),
            event_time=event_time,
            conflict_state=entity.conflict_state,
            policy=policy,
            allow_fallback=allow_fallback,
        )
        signals_changed = merged_signals != existing_signals
        source, trust = _primary_confidence_fields(
            result,
            default_source=entity.source or DEFAULT_SOURCE,
            default_trust=entity.trust,
        )
        new_confidence = round(result.confidence, 6)
        model = result.to_dict()
        changed = (
            abs(new_confidence - float(entity.confidence)) > 1e-4
            or source != entity.source
            or trust != round(float(entity.trust), 6)
            or signals_changed
            or _confidence_model_changed(
                existing_props.get("confidence_model"), model
            )
        )
        if not changed:
            return None, result, merged_signals
        payload: Dict[str, Any] = {
            "edge_id" if is_edge else "node_id": entity.id,
            "confidence": new_confidence,
            "source": source,
            "trust": trust,
            "observed_at": merged_observed,
            "conflict_state": entity.conflict_state,
            "properties": {"confidence_model": model},
        }
        if signals_changed:
            payload["signals"] = copy.deepcopy(merged_signals)
        package = {
            "kind": "updated_edge" if is_edge else "updated_node",
            "event_type": "confidence_updated",
            "payload": payload,
            "id": entity.id,
        }
        return package, result, merged_signals

    def _collect_confidence_updates(
        self,
        *,
        event_time: str,
        policy: Any = None,
        allow_fallback: bool = True,
        node_filter: Optional[Callable[[Any], bool]] = None,
        edge_filter: Optional[Callable[[Any], bool]] = None,
        signals_for: Optional[Callable[[Any], Sequence[Any]]] = None,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        packages: List[Dict[str, Any]] = []
        stale_nodes: List[str] = []
        stale_edges: List[str] = []
        for node in self.graph.nodes():
            if node_filter is not None and not node_filter(node):
                continue
            node_signals = signals_for(node) if signals_for is not None else None
            package, result, _ = self._confidence_update_for_entity(
                node,
                is_edge=False,
                event_time=event_time,
                policy=policy,
                signals=node_signals,
                allow_fallback=allow_fallback,
            )
            if result.stale:
                stale_nodes.append(str(node.id))
            if package is not None:
                packages.append(package)
        for edge in self.graph.edges():
            if edge_filter is not None and not edge_filter(edge):
                continue
            edge_signals = signals_for(edge) if signals_for is not None else None
            package, result, _ = self._confidence_update_for_entity(
                edge,
                is_edge=True,
                event_time=event_time,
                policy=policy,
                signals=edge_signals,
                allow_fallback=allow_fallback,
            )
            if result.stale:
                stale_edges.append(str(edge.id))
            if package is not None:
                packages.append(package)
        packages.sort(key=lambda item: (item["event_type"], item["id"]))
        summary = {
            "stale_node_ids": sorted(set(stale_nodes)),
            "stale_edge_ids": sorted(set(stale_edges)),
        }
        return packages, summary

    def refresh_confidence(
        self,
        *,
        timestamp: Optional[str] = None,
        policy: Any = None,
    ) -> Dict[str, Any]:
        graph = self._ensure_writable_graph()
        event_time = self._sync_clock(timestamp)
        active_policy = confidence.ConfidencePolicy.from_value(policy)
        packages, summary = self._collect_confidence_updates(
            event_time=event_time,
            policy=active_policy,
            allow_fallback=True,
        )
        self._preflight(packages, event_time, graph)
        changed_nodes: List[str] = []
        changed_edges: List[str] = []
        for package in packages:
            self._append_raw_event(
                package["event_type"],
                package["payload"],
                event_time,
                prefix="confidence",
            )
            if package["kind"] == "updated_edge":
                changed_edges.append(str(package["id"]))
            else:
                changed_nodes.append(str(package["id"]))
        return {
            "events_appended": len(packages),
            "changed_node_ids": changed_nodes,
            "changed_edge_ids": changed_edges,
            "stale_node_ids": summary["stale_node_ids"],
            "stale_edge_ids": summary["stale_edge_ids"],
            "policy_version": active_policy.version,
            "timestamp": event_time,
        }

    def record_policy_change(
        self,
        policy_version: str,
        *,
        reason: str = "policy_changed",
        timestamp: Optional[str] = None,
        policy: Any = None,
        refresh: bool = True,
    ) -> Dict[str, Any]:
        graph = self._ensure_writable_graph()
        event_time = self._sync_clock(timestamp)
        version = require_text(
            policy_version,
            "policy_version",
            max_length=MAX_SOURCE_LENGTH,
        )
        safe_reason = _safe_text(reason or "policy_changed", 512) or "policy_changed"
        payload: Dict[str, Any] = {
            "policy_version": version,
            "reason": safe_reason,
        }
        self._append_raw_event(
            "policy_changed", payload, event_time, prefix="policy"
        )
        self.last_invalidation = {
            "kind": "policy_changed",
            "policy_version": version,
            "reason": safe_reason,
            "timestamp": event_time,
        }
        result: Dict[str, Any] = {
            "policy_version": version,
            "timestamp": event_time,
            "events_appended": 1,
        }
        if refresh:
            active_policy = confidence.ConfidencePolicy.from_value(policy)
            if active_policy.version != version:
                policy_data = active_policy.to_dict()
                policy_data["version"] = version
                active_policy = confidence.ConfidencePolicy.from_value(
                    policy_data
                )
            refreshed = self.refresh_confidence(
                timestamp=event_time, policy=active_policy
            )
            result.update(refreshed)
            result["events_appended"] = int(result["events_appended"]) + 1
            result["policy_version"] = version
        return result

    def supersede_fact(
        self,
        target_id: Optional[str] = None,
        *,
        node_id: Optional[str] = None,
        edge_id: Optional[str] = None,
        superseded_by: str = "",
        reason: str = "superseded",
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        graph = self._ensure_writable_graph()
        event_time = self._sync_clock(timestamp)
        target_type = ""
        resolved_id = node_id or edge_id or target_id
        if node_id is not None:
            target_type = "node"
        elif edge_id is not None:
            target_type = "edge"
        elif resolved_id is not None:
            try:
                graph.get_node(resolved_id)
                target_type = "node"
            except GraphNotFoundError:
                try:
                    graph.get_edge(resolved_id)
                    target_type = "edge"
                except GraphNotFoundError as exc:
                    raise GraphNotFoundError("fact not found") from exc
        if not resolved_id:
            raise GraphValidationError("target fact id is required")
        if target_type == "node":
            graph.get_node(resolved_id)
            payload: Dict[str, Any] = {"node_id": resolved_id}
        else:
            graph.get_edge(resolved_id)
            payload = {"edge_id": resolved_id}
        safe_reason = _safe_text(reason or "superseded", 512) or "superseded"
        payload["reason"] = safe_reason
        if superseded_by:
            payload["superseded_by"] = require_text(
                superseded_by,
                "superseded_by",
                max_length=MAX_ID_LENGTH,
            )
        self._append_raw_event(
            "fact_superseded", payload, event_time, prefix="supersede"
        )
        self.last_invalidation = {
            "kind": "fact_superseded",
            "target_id": resolved_id,
            "target_type": target_type,
            "superseded_by": superseded_by or "",
            "reason": safe_reason,
            "timestamp": event_time,
        }
        return {
            "events_appended": 1,
            "target_id": resolved_id,
            "target_type": target_type,
            "superseded_by": superseded_by or "",
            "timestamp": event_time,
        }

    def invalidate_node(
        self,
        node_id: str,
        *,
        reason: str = "invalidated",
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        graph = self._ensure_writable_graph()
        event_time = self._sync_clock(timestamp)
        target = require_text(node_id, "node_id", max_length=MAX_ID_LENGTH)
        graph.get_node(target)
        safe_reason = _safe_text(reason or "invalidated", 512) or "invalidated"
        payload = {"node_id": target, "reason": safe_reason}
        self._append_raw_event(
            "node_invalidated", payload, event_time, prefix="invalidate"
        )
        self.last_invalidation = {
            "kind": "node_invalidated",
            "target_id": target,
            "target_type": "node",
            "reason": safe_reason,
            "timestamp": event_time,
        }
        return {
            "events_appended": 1,
            "target_id": target,
            "target_type": "node",
            "timestamp": event_time,
        }

    def invalidate_edge(
        self,
        edge_id: str,
        *,
        reason: str = "invalidated",
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        graph = self._ensure_writable_graph()
        event_time = self._sync_clock(timestamp)
        target = require_text(edge_id, "edge_id", max_length=MAX_ID_LENGTH)
        graph.get_edge(target)
        safe_reason = _safe_text(reason or "invalidated", 512) or "invalidated"
        payload = {"edge_id": target, "reason": safe_reason}
        self._append_raw_event(
            "edge_invalidated", payload, event_time, prefix="invalidate"
        )
        self.last_invalidation = {
            "kind": "edge_invalidated",
            "target_id": target,
            "target_type": "edge",
            "reason": safe_reason,
            "timestamp": event_time,
        }
        return {
            "events_appended": 1,
            "target_id": target,
            "target_type": "edge",
            "timestamp": event_time,
        }

    def invalidate_evidence(
        self,
        evidence_id: str,
        *,
        reason: str = "evidence_invalidated",
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        graph = self._ensure_writable_graph()
        event_time = self._sync_clock(timestamp)
        target = require_text(
            evidence_id, "evidence_id", max_length=MAX_ID_LENGTH
        )
        evidence = graph.get_node(target)
        if evidence.type != "Evidence":
            raise GraphValidationError("target node is not an Evidence node")
        evidence_props = thaw_json(evidence.properties)
        digest = ""
        if isinstance(evidence_props, Mapping):
            digest = str(
                evidence_props.get("sha256")
                or evidence_props.get("digest")
                or ""
            ).strip()
        tokens = {target}
        if digest:
            tokens.update({digest, f"sha256:{digest}"})
        safe_reason = (
            _safe_text(reason or "evidence_invalidated", 512)
            or "evidence_invalidated"
        )
        payload = {"node_id": target, "reason": safe_reason}
        self._append_raw_event(
            "node_invalidated", payload, event_time, prefix="invalidate"
        )

        def artifact_matches(entity: Any) -> bool:
            if target in getattr(entity, "evidence_ids", ()):
                return True
            for signal in thaw_json(entity.signals) or []:
                if not isinstance(signal, Mapping):
                    continue
                if signal.get("type") != "confidence_signal":
                    continue
                artifact = str(signal.get("artifact") or "").strip()
                if artifact and artifact in tokens:
                    return True
            return False

        def filtered_signals(entity: Any) -> List[Any]:
            raw_signals = thaw_json(entity.signals)
            if not isinstance(raw_signals, list):
                return []
            updated: List[Any] = []
            for signal in raw_signals:
                if not isinstance(signal, Mapping):
                    updated.append(copy.deepcopy(signal))
                    continue
                signal_copy = copy.deepcopy(dict(signal))
                if signal_copy.get("type") == "confidence_signal":
                    artifact = str(signal_copy.get("artifact") or "").strip()
                    if artifact and artifact in tokens:
                        signal_copy["invalidated"] = True
                        signal_copy["invalidated_by"] = target
                updated.append(signal_copy)
            return updated

        packages, _ = self._collect_confidence_updates(
            event_time=event_time,
            allow_fallback=False,
            node_filter=lambda item: item.id != target and artifact_matches(item),
            edge_filter=artifact_matches,
            signals_for=filtered_signals,
        )
        self._preflight(packages, event_time, graph)
        updated_nodes: List[str] = []
        updated_edges: List[str] = []
        for package in packages:
            self._append_raw_event(
                package["event_type"],
                package["payload"],
                event_time,
                prefix="confidence",
            )
            if package["kind"] == "updated_edge":
                updated_edges.append(str(package["id"]))
            else:
                updated_nodes.append(str(package["id"]))
        self.last_invalidation = {
            "kind": "evidence_invalidated",
            "target_id": target,
            "target_type": "node",
            "evidence_id": target,
            "reason": safe_reason,
            "timestamp": event_time,
            "updated_node_ids": updated_nodes,
            "updated_edge_ids": updated_edges,
        }
        return {
            "events_appended": 1 + len(packages),
            "target_id": target,
            "target_type": "node",
            "evidence_id": target,
            "updated_node_ids": updated_nodes,
            "updated_edge_ids": updated_edges,
            "timestamp": event_time,
        }

    def confidence_map(self) -> Dict[str, Dict[str, Any]]:
        self.ensure_loaded()
        return confidence.confidence_map_from_graph(self.graph)

    def stale_fact_ids(
        self,
        *,
        timestamp: Optional[str] = None,
        policy: Any = None,
    ) -> Dict[str, List[str]]:
        self.ensure_loaded()
        now = timestamp if timestamp not in (None, "") else self.clock()
        return confidence.stale_fact_ids(
            self.graph, now=now, policy=policy
        )

    def _merge_node_draft(
        self,
        draft: _NodeDraft,
        existing: Optional[GraphNode],
        event_time: str,
    ) -> Optional[Dict[str, Any]]:
        if existing is None:
            result, effective_signals = _confidence_result_for_entity(
                signals=draft.signals,
                fact_type=draft.type,
                source=draft.source,
                confidence_value=draft.confidence,
                trust=draft.trust,
                observed_at=draft.observed_at or event_time,
                provenance=draft.provenance,
                event_time=event_time,
                conflict_state=draft.conflict_state,
            )
            source, trust = _primary_confidence_fields(
                result,
                default_source=draft.source,
                default_trust=draft.trust,
            )
            properties = copy.deepcopy(draft.properties)
            properties["confidence_model"] = result.to_dict()
            return {
                "id": draft.id,
                "type": draft.type,
                "confidence": round(result.confidence, 6),
                "source": source,
                "labels": list(draft.labels),
                "properties": properties,
                "created_at": event_time,
                "observed_at": draft.observed_at or event_time,
                "trust": trust,
                "provenance": copy.deepcopy(draft.provenance),
                "signals": effective_signals,
                "conflict_state": draft.conflict_state,
            }
        if existing.type != draft.type:
            raise GraphValidationError("node type cannot change")
        existing_props = thaw_json(existing.properties)
        merged_props, status_change = _merge_properties(
            existing_props,
            draft.properties,
            finding_status=draft.type == "Finding",
        )
        existing_signals = thaw_json(existing.signals)
        merged_signals = _sorted_unique_entries(
            [*existing_signals, *draft.signals], limit=MAX_SIGNALS_ITEMS
        )
        status_conflict = False
        if status_change is not None:
            status_conflict = True
            conflict_signal = {
                "type": "conflict",
                "field": "status",
                "values": sorted(set(status_change)),
            }
            merged_signals = _add_sorted_unique(
                merged_signals, conflict_signal, limit=MAX_SIGNALS_ITEMS
            )
        existing_conflict = existing.conflict_state
        if status_conflict:
            merged_conflict = "conflict"
        elif existing_conflict == "conflict" or draft.conflict_state == "conflict":
            merged_conflict = "conflict"
        elif existing_conflict == "resolved":
            merged_conflict = "resolved"
        else:
            merged_conflict = "none"
        merged_labels = sorted(set(existing.labels) | set(draft.labels))[
            :MAX_LABEL_COUNT
        ]
        existing_prov = thaw_json(existing.provenance)
        merged_prov = _sorted_unique_entries(
            [*existing_prov, *draft.provenance], limit=MAX_PROVENANCE_ITEMS
        )
        merged_observed = _latest_timestamp(
            existing.observed_at, draft.observed_at or event_time
        )
        result, merged_signals = _confidence_result_for_entity(
            signals=merged_signals,
            fact_type=draft.type,
            source=existing.source if existing.source else draft.source,
            confidence_value=max(existing.confidence, draft.confidence),
            trust=max(existing.trust, draft.trust),
            observed_at=merged_observed,
            provenance=merged_prov,
            event_time=event_time,
            conflict_state=merged_conflict,
        )
        existing_model = existing_props.get("confidence_model")
        model = result.to_dict()
        new_source, new_trust = _primary_confidence_fields(
            result,
            default_source=existing.source if existing.source else draft.source,
            default_trust=max(existing.trust, draft.trust),
        )
        confidence_changed = (
            merged_signals != existing_signals
            or merged_conflict != existing.conflict_state
            or _confidence_model_changed(existing_model, model)
            or new_source != existing.source
            or new_trust != existing.trust
            or abs(float(result.confidence) - float(existing.confidence))
            > 1e-4
        )
        if confidence_changed:
            merged_confidence = round(result.confidence, 6)
            merged_source = new_source
            merged_trust = new_trust
            merged_props["confidence_model"] = model
        else:
            merged_confidence = existing.confidence
            merged_source = existing.source
            merged_trust = existing.trust
        changed = (
            merged_confidence != existing.confidence
            or merged_source != existing.source
            or merged_labels != list(existing.labels)
            or merged_props != existing_props
            or merged_observed != existing.observed_at
            or merged_trust != existing.trust
            or merged_prov != existing_prov
            or merged_signals != existing_signals
            or merged_conflict != existing.conflict_state
        )
        if not changed:
            return None
        return {
            "id": draft.id,
            "type": draft.type,
            "confidence": merged_confidence,
            "source": merged_source,
            "labels": merged_labels,
            "properties": merged_props,
            "created_at": existing.created_at,
            "observed_at": merged_observed,
            "trust": merged_trust,
            "provenance": merged_prov,
            "signals": merged_signals,
            "conflict_state": merged_conflict,
        }

    def _merge_edge_draft(
        self,
        draft: _EdgeDraft,
        existing: Optional[GraphEdge],
        event_time: str,
    ) -> Optional[Dict[str, Any]]:
        if existing is None:
            result, effective_signals = _confidence_result_for_entity(
                signals=draft.signals,
                fact_type=draft.type,
                source=draft.source,
                confidence_value=draft.confidence,
                trust=draft.trust,
                observed_at=draft.observed_at or event_time,
                provenance=draft.provenance,
                event_time=event_time,
                conflict_state=draft.conflict_state,
            )
            source, trust = _primary_confidence_fields(
                result,
                default_source=draft.source,
                default_trust=draft.trust,
            )
            properties = copy.deepcopy(draft.properties)
            properties["confidence_model"] = result.to_dict()
            return {
                "id": draft.id,
                "from": draft.from_id,
                "to": draft.to_id,
                "type": draft.type,
                "confidence": round(result.confidence, 6),
                "source": source,
                "labels": list(draft.labels),
                "properties": properties,
                "created_at": event_time,
                "observed_at": draft.observed_at or event_time,
                "trust": trust,
                "provenance": copy.deepcopy(draft.provenance),
                "signals": effective_signals,
                "conflict_state": draft.conflict_state,
            }
        if (
            existing.from_id != draft.from_id
            or existing.to_id != draft.to_id
            or existing.type != draft.type
        ):
            raise GraphValidationError("edge endpoints or type cannot change")
        existing_props = thaw_json(existing.properties)
        merged_props, _ = _merge_properties(existing_props, draft.properties)
        existing_signals = thaw_json(existing.signals)
        merged_signals = _sorted_unique_entries(
            [*existing_signals, *draft.signals], limit=MAX_SIGNALS_ITEMS
        )
        existing_prov = thaw_json(existing.provenance)
        merged_prov = _sorted_unique_entries(
            [*existing_prov, *draft.provenance], limit=MAX_PROVENANCE_ITEMS
        )
        if existing.conflict_state == "conflict" or draft.conflict_state == "conflict":
            merged_conflict = "conflict"
        elif existing.conflict_state == "resolved":
            merged_conflict = "resolved"
        else:
            merged_conflict = "none"
        merged_labels = sorted(set(existing.labels) | set(draft.labels))[
            :MAX_LABEL_COUNT
        ]
        merged_observed = _latest_timestamp(
            existing.observed_at, draft.observed_at or event_time
        )
        result, merged_signals = _confidence_result_for_entity(
            signals=merged_signals,
            fact_type=draft.type,
            source=existing.source if existing.source else draft.source,
            confidence_value=max(existing.confidence, draft.confidence),
            trust=max(existing.trust, draft.trust),
            observed_at=merged_observed,
            provenance=merged_prov,
            event_time=event_time,
            conflict_state=merged_conflict,
        )
        existing_model = existing_props.get("confidence_model")
        model = result.to_dict()
        new_source, new_trust = _primary_confidence_fields(
            result,
            default_source=existing.source if existing.source else draft.source,
            default_trust=max(existing.trust, draft.trust),
        )
        confidence_changed = (
            merged_signals != existing_signals
            or merged_conflict != existing.conflict_state
            or _confidence_model_changed(existing_model, model)
            or new_source != existing.source
            or new_trust != existing.trust
            or abs(float(result.confidence) - float(existing.confidence))
            > 1e-4
        )
        if confidence_changed:
            merged_confidence = round(result.confidence, 6)
            merged_source = new_source
            merged_trust = new_trust
            merged_props["confidence_model"] = model
        else:
            merged_confidence = existing.confidence
            merged_source = existing.source
            merged_trust = existing.trust
        changed = (
            merged_confidence != existing.confidence
            or merged_source != existing.source
            or merged_labels != list(existing.labels)
            or merged_props != existing_props
            or merged_observed != existing.observed_at
            or merged_trust != existing.trust
            or merged_prov != existing_prov
            or merged_signals != existing_signals
            or merged_conflict != existing.conflict_state
        )
        if not changed:
            return None
        return {
            "id": draft.id,
            "from": draft.from_id,
            "to": draft.to_id,
            "type": draft.type,
            "confidence": merged_confidence,
            "source": merged_source,
            "labels": merged_labels,
            "properties": merged_props,
            "created_at": existing.created_at,
            "observed_at": merged_observed,
            "trust": merged_trust,
            "provenance": merged_prov,
            "signals": merged_signals,
            "conflict_state": merged_conflict,
        }

    def _existing_node(
        self, graph: Any, node_id: str
    ) -> Optional[GraphNode]:
        try:
            return graph.get_node(node_id, include_invalidated=True)
        except GraphNotFoundError:
            return None

    def _existing_edge(
        self, graph: Any, edge_id_value: str
    ) -> Optional[GraphEdge]:
        try:
            return graph.get_edge(edge_id_value, include_invalidated=True)
        except GraphNotFoundError:
            return None

    def _plan_actions(
        self,
        builder: _DraftBuilder,
        graph: Any,
        event_time: str,
        warnings: List[str],
    ) -> List[Dict[str, Any]]:
        node_actions: List[Dict[str, Any]] = []
        edge_actions: List[Dict[str, Any]] = []
        link_actions: List[Dict[str, Any]] = []
        active_node_ids: Set[str] = {node.id for node in graph.nodes()}
        node_types: Dict[str, str] = {
            node.id: node.type for node in graph.nodes()
        }
        existing_nodes: Dict[str, Optional[GraphNode]] = {}
        for node_id in sorted(builder.nodes):
            draft = builder.nodes[node_id]
            existing = self._existing_node(graph, node_id)
            existing_nodes[node_id] = existing
            if existing is not None and existing.invalidated:
                warnings.append(
                    _safe_text(f"invalidated_node_skipped:{node_id}", 512)
                )
                continue
            payload = self._merge_node_draft(draft, existing, event_time)
            active_node_ids.add(node_id)
            node_types[node_id] = draft.type
            if payload is None:
                continue
            if existing is None:
                kind = "new_node"
                expected_version = 1
            else:
                kind = "updated_node"
                expected_version = existing.version + 1
            node_actions.append(
                {
                    "kind": kind,
                    "event_type": "node_upserted",
                    "payload": {"node": payload},
                    "id": node_id,
                    "node_type": draft.type,
                    "version": expected_version,
                    "existing": existing,
                }
            )
        existing_edges: Dict[str, Optional[GraphEdge]] = {}
        for edge_id_value in sorted(builder.edges):
            edge_draft = builder.edges[edge_id_value]
            if (
                edge_draft.from_id not in active_node_ids
                or edge_draft.to_id not in active_node_ids
            ):
                warnings.append(
                    _safe_text(f"edge_missing_endpoint:{edge_id_value}", 512)
                )
                continue
            existing_edge = self._existing_edge(graph, edge_id_value)
            existing_edges[edge_id_value] = existing_edge
            if existing_edge is not None and existing_edge.invalidated:
                warnings.append(
                    _safe_text(f"invalidated_edge_skipped:{edge_id_value}", 512)
                )
                continue
            payload = self._merge_edge_draft(
                edge_draft, existing_edge, event_time
            )
            if payload is None:
                continue
            if existing_edge is None:
                kind = "new_edge"
                expected_version = 1
            else:
                kind = "updated_edge"
                expected_version = existing_edge.version + 1
            edge_actions.append(
                {
                    "kind": kind,
                    "event_type": "edge_upserted",
                    "payload": {"edge": payload},
                    "id": edge_id_value,
                    "version": expected_version,
                    "existing": existing_edge,
                }
            )
        for evidence_id_value in sorted(builder.evidence_targets):
            target_ids = sorted(builder.evidence_targets[evidence_id_value])
            if (
                evidence_id_value not in active_node_ids
                or node_types.get(evidence_id_value) != "Evidence"
            ):
                warnings.append(
                    _safe_text(
                        f"evidence_missing:{evidence_id_value}", 512
                    )
                )
                continue
            for target_id in target_ids:
                if (
                    target_id not in active_node_ids
                    or target_id not in node_types
                ):
                    warnings.append(
                        _safe_text(
                            f"evidence_target_missing:{target_id}", 512
                        )
                    )
                    continue
                existing_target = existing_nodes.get(target_id)
                if existing_target is None:
                    if target_id in node_types and target_id in {
                        node.id for node in graph.nodes()
                    }:
                        existing_target = self._existing_node(graph, target_id)
                if (
                    existing_target is not None
                    and not existing_target.invalidated
                    and evidence_id_value in existing_target.evidence_ids
                ):
                    continue
                link_actions.append(
                    {
                        "kind": "evidence_link",
                        "event_type": "evidence_linked",
                        "payload": {
                            "evidence_id": evidence_id_value,
                            "node_id": target_id,
                        },
                        "id": f"{evidence_id_value}->{target_id}",
                        "evidence_id": evidence_id_value,
                        "target_id": target_id,
                    }
                )
        link_actions.sort(
            key=lambda item: (item["evidence_id"], item["target_id"])
        )
        return node_actions + edge_actions + link_actions

    def _preflight(
        self,
        packages: Sequence[Mapping[str, Any]],
        event_time: str,
        graph: Any,
    ) -> None:
        for package in packages:
            payload = package["payload"]
            if not isinstance(payload, Mapping):
                raise GraphValidationError("event payload must be an object")
            validate_json_value(payload)
            ensure_no_secrets(payload)
            event_type = package["event_type"]
            if event_type == "node_upserted":
                raw = payload["node"]
                existing = package.get("existing")
                GraphNode(
                    id=raw["id"],
                    type=raw["type"],
                    version=int(package["version"]),
                    confidence=raw["confidence"],
                    source=raw["source"],
                    labels=tuple(raw.get("labels", ())),
                    properties=raw.get("properties", {}),
                    created_at=raw["created_at"],
                    updated_at=event_time,
                    observed_at=raw.get("observed_at", ""),
                    trust=raw["trust"],
                    provenance=tuple(raw.get("provenance", ())),
                    signals=tuple(raw.get("signals", ())),
                    conflict_state=raw.get("conflict_state", "none"),
                    evidence_ids=(
                        tuple(existing.evidence_ids)
                        if existing is not None
                        else ()
                    ),
                )
            elif event_type == "edge_upserted":
                raw = payload["edge"]
                existing_edge = package.get("existing")
                GraphEdge(
                    id=raw["id"],
                    from_id=raw["from"],
                    to_id=raw["to"],
                    type=raw["type"],
                    dimension=EDGE_DIMENSION_BY_TYPE[raw["type"]],
                    version=int(package["version"]),
                    confidence=raw["confidence"],
                    source=raw["source"],
                    labels=tuple(raw.get("labels", ())),
                    properties=raw.get("properties", {}),
                    created_at=raw["created_at"],
                    updated_at=event_time,
                    observed_at=raw.get("observed_at", ""),
                    trust=raw["trust"],
                    provenance=tuple(raw.get("provenance", ())),
                    signals=tuple(raw.get("signals", ())),
                    conflict_state=raw.get("conflict_state", "none"),
                    evidence_ids=(
                        tuple(existing_edge.evidence_ids)
                        if existing_edge is not None
                        else ()
                    ),
                )
            elif event_type == "evidence_linked":
                require_text(
                    payload.get("evidence_id"),
                    "evidence_id",
                    max_length=MAX_ID_LENGTH,
                )
                require_text(
                    payload.get("node_id"),
                    "node_id",
                    max_length=MAX_ID_LENGTH,
                )
            elif event_type == "confidence_updated":
                target_id = payload.get("node_id") or payload.get("edge_id")
                require_text(
                    target_id,
                    "target_id",
                    max_length=MAX_ID_LENGTH,
                )
                conf_value = payload.get("confidence")
                if (
                    isinstance(conf_value, bool)
                    or not isinstance(conf_value, (int, float))
                    or not (0.0 <= float(conf_value) <= 1.0)
                ):
                    raise GraphValidationError(
                        "confidence_updated confidence must be between 0 and 1"
                    )
            else:
                raise GraphValidationError("unsupported graph ingest event")
            if graph.read_only:
                reason = graph.read_only_reason or "graph is read-only"
                if "Integrity-Error" not in reason:
                    reason = f"Integrity-Error: {reason}"
                raise GraphReadOnlyError(reason)
