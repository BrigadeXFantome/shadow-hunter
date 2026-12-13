#!/usr/bin/env python3
"""Findings schema v2: capability inference, migration, merging and validation."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

SCHEMA_VERSION = 2

CONFIDENCE_BY_STATUS = {
    "Confirmed": 1.0,
    "Potential": 0.5,
    "Info": 0.1,
    "FalsePositive": 0.0,
}

STATUS_RANK = {"Confirmed": 3, "Potential": 2, "FalsePositive": 1}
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


def infer_capability(category: str = "", name: str = "") -> str:
    haystack = f"{name} {category}".strip().lower()
    for capability, patterns in CAPABILITY_PATTERNS:
        if any(pattern in haystack for pattern in patterns):
            return capability
    return "unknown"


def infer_effects(capability: str) -> List[str]:
    return list(CAPABILITY_EFFECTS.get(capability, []))


def _as_confidence(value: Any, status: str) -> float:
    if value is None or value == "":
        return float(CONFIDENCE_BY_STATUS.get(status, 0.1))
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return float(CONFIDENCE_BY_STATUS.get(status, 0.1))


def migrate_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")
    out = dict(finding)
    out["schema_version"] = SCHEMA_VERSION
    out["confidence"] = _as_confidence(out.get("confidence"), out.get("status", ""))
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


def validate_finding(finding: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not isinstance(finding, dict):
        return ["finding is not a dict"]
    for field in REQUIRED_FIELDS:
        if field not in finding or finding[field] is None:
            errors.append(f"missing field: {field}")
    if finding.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")
    confidence = finding.get("confidence")
    if not isinstance(confidence, (int, float)) or not 0.0 <= float(confidence) <= 1.0:
        errors.append("confidence must be within [0, 1]")
    if not isinstance(finding.get("capability"), str) or not finding.get("capability"):
        errors.append("capability must be a non-empty string")
    effects = finding.get("effects")
    if not isinstance(effects, list) or not all(isinstance(e, str) for e in effects):
        errors.append("effects must be a list of strings")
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


def merge_findings(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    left = migrate_finding(existing)
    right = migrate_finding(incoming)

    out = dict(left)
    out["status"] = (
        right["status"]
        if STATUS_RANK.get(right.get("status", ""), 0) > STATUS_RANK.get(left.get("status", ""), 0)
        else left.get("status", right.get("status"))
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

    out["confidence"] = max(float(left.get("confidence") or 0.0), float(right.get("confidence") or 0.0))
    out["cvss"] = max(_cvss(left.get("cvss")), _cvss(right.get("cvss")))
    if not out.get("capability"):
        out["capability"] = right.get("capability")
    if not out.get("source_action"):
        out["source_action"] = right.get("source_action")

    evidence = dict(right.get("evidence") or {})
    evidence.update(left.get("evidence") or {})
    out["evidence"] = evidence

    out["risk"] = _merge_risk(left.get("risk"), right.get("risk"))
    if out.get("poc_response"):
        out["poc_response"] = out["poc_response"][:50000]
    if not out.get("timestamp") and right.get("timestamp"):
        out["timestamp"] = right["timestamp"]
    out["schema_version"] = SCHEMA_VERSION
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
