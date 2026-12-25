#!/usr/bin/env python3
"""
report_gen.py — Phase 5: Consolidated VAPT Reporting
  - Merges findings across all phases (JSONL files in output/*/findings.jsonl)
  - Deduplicates by key with evidence-aware status ranking
  - Generates: output/report.md, output/report.html, output/exec-summary.md,
               output/exec-summary.html, output/findings.csv, output/findings.sarif,
               output/findings-merged.json, output/poc-full/*
  - Applies centralized redaction, HTML escaping, and a fail-closed final scan
"""

import copy
import csv
import glob
import html
import io
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import findings_schema

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEVERITY_CLASSES = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}
CSV_FIELDS = (
    "key", "host", "port", "category", "name", "severity", "status",
    "confidence", "capability", "cvss", "source_action", "phases",
    "description", "remediation", "references", "evidence",
)
CORE_STATUSES = (
    "Confirmed",
    "Executed",
    "Compensated",
    "Simulated",
    "Suspended",
    "Denied",
    "Suspected",
)
LEGACY_STATUSES = ("Potential", "Info", "FalsePositive")
IMPACT_LABELS = (
    "Operator-Provided",
    "Model-Based-Estimate",
    "Not-Quantified",
)
_RAW_KEYS = (
    "raw_output",
    "raw",
    "raw_exchange",
    "http_exchange",
    "content",
    "output",
)


class ReportRedactionError(findings_schema.SecretRedactionError):
    """Raised when report redaction cannot be verified."""


def _esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def _md_safe(value):
    return html.escape("" if value is None else str(value), quote=False)


def _sanitize_finding(finding, base_dir=None, extra_patterns=None):
    if not isinstance(finding, dict):
        raise ReportRedactionError("report finding must be a dict")
    raw_finding_redaction = finding.get("redaction")
    if isinstance(raw_finding_redaction, dict) and raw_finding_redaction.get("applied") is False:
        raise ReportRedactionError("finding redaction metadata is not verified")
    _, raw_artifact = findings_schema.locate_evidence_artifact(finding)
    if isinstance(raw_artifact, dict):
        raw_artifact_redaction = raw_artifact.get("redaction")
        if isinstance(raw_artifact_redaction, dict) and raw_artifact_redaction.get("applied") is False:
            raise ReportRedactionError("evidence artifact redaction metadata is not verified")
    effective_base = base_dir
    if effective_base is None:
        marker_base = finding.get("_pentx_base_dir")
        if isinstance(marker_base, str) and marker_base:
            effective_base = marker_base
    try:
        migrated = findings_schema.migrate_finding(
            copy.deepcopy(finding),
            base_dir=effective_base,
            extra_patterns=extra_patterns,
        )
    except findings_schema.SecretRedactionError as exc:
        raise ReportRedactionError(str(exc)) from exc
    except findings_schema.EvidenceArtifactError as exc:
        raise ReportRedactionError(str(exc)) from exc
    finding_redaction = migrated.get("redaction")
    if isinstance(finding_redaction, dict) and finding_redaction.get("applied") is False:
        raise ReportRedactionError("finding redaction metadata is not verified")
    _, artifact = findings_schema.locate_evidence_artifact(migrated)
    if isinstance(artifact, dict):
        artifact_redaction = artifact.get("redaction")
        if isinstance(artifact_redaction, dict) and artifact_redaction.get("applied") is False:
            raise ReportRedactionError("evidence artifact redaction metadata is not verified")
    if effective_base is not None:
        migrated["_pentx_base_dir"] = str(effective_base)
    return migrated


def _sanitize_findings(findings, base_dir=None, extra_patterns=None):
    sanitized = []
    for finding in findings or []:
        if isinstance(finding, dict):
            sanitized.append(
                _sanitize_finding(
                    finding,
                    base_dir=base_dir,
                    extra_patterns=extra_patterns,
                )
            )
    return sanitized


def _public_finding(finding):
    public = copy.deepcopy(finding)
    for key in list(public):
        if str(key).startswith("_pentx_"):
            public.pop(key, None)
    field, artifact = findings_schema.locate_evidence_artifact(public)
    if field and isinstance(artifact, dict):
        clean_artifact = findings_schema.strip_artifact_raw(artifact)
        for path_key in ("artifact_path", "path"):
            value = clean_artifact.get(path_key)
            if isinstance(value, str) and value and Path(value).is_absolute():
                resolved = Path(value)
                if resolved.parent.name == "evidence":
                    clean_artifact[path_key] = f"evidence/{resolved.name}"
        if field == "evidence" and isinstance(public.get("evidence"), dict):
            public["evidence"] = clean_artifact
        else:
            public[field] = clean_artifact
    evidence = public.get("evidence")
    if isinstance(evidence, dict):
        evidence = copy.deepcopy(evidence)
        for key in _RAW_KEYS:
            evidence.pop(key, None)
        nested = evidence.get("artifact")
        if isinstance(nested, dict):
            evidence["artifact"] = findings_schema.strip_artifact_raw(nested)
        public["evidence"] = evidence
    return public


def verify_report_safety(text, label="report", extra_patterns=None):
    value = "" if text is None else str(text)
    try:
        detected = findings_schema.find_secret_patterns(
            value, extra_patterns=extra_patterns
        )
    except findings_schema.SecretRedactionError as exc:
        raise ReportRedactionError(f"cannot verify redaction for {label}: {exc}") from exc
    if detected:
        raise ReportRedactionError(
            f"secret patterns detected in {label}: {', '.join(sorted(set(detected)))}"
        )
    return value


def scan_for_secrets(text, extra_patterns=None):
    return findings_schema.find_secret_patterns(text, extra_patterns=extra_patterns)


def load_all(findings_dirs, *, extra_patterns=None):
    merged = {}
    for d in findings_dirs:
        base = Path(d)
        path = base / "findings.jsonl" if base.is_dir() else base
        base_dir = base if base.is_dir() else base.parent
        if not path.exists():
            continue
        phase = _phase_of(base)
        for line in path.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except Exception:
                continue
            if not isinstance(raw, dict):
                continue
            finding = _sanitize_finding(
                raw,
                base_dir=base_dir,
                extra_patterns=extra_patterns,
            )
            artifact_field, artifact = findings_schema.locate_evidence_artifact(finding)
            if artifact_field and isinstance(artifact, dict):
                for path_key in ("artifact_path", "path"):
                    value = artifact.get(path_key)
                    if isinstance(value, str) and value and not Path(value).is_absolute():
                        artifact[path_key] = str((base_dir / value).resolve())
                finding[artifact_field] = artifact
            key = finding.get("key")
            if not key:
                continue
            incoming_phase = _phase_of(d) if str(phase) == "?" else phase
            if key in merged:
                old = merged[key]
                merged_row = findings_schema.merge_findings(
                    old,
                    finding,
                    base_dir=base_dir,
                    extra_patterns=extra_patterns,
                )
                phases = set(_as_list(old.get("phases"))) | set(_as_list(finding.get("phases")))
                phases.add(incoming_phase)
                merged_row["phases"] = phases
                merged_row["_pentx_base_dir"] = str(base_dir)
                merged[key] = merged_row
            else:
                finding["phases"] = set([incoming_phase])
                finding["_pentx_base_dir"] = str(base_dir)
                merged[key] = finding
    return list(merged.values())


def _phase_of(d):
    s = str(d)
    for p in ["phase1", "phase2", "phase3", "phase4"]:
        if p in s:
            return p
    return "?"


def _sorted_findings(findings):
    return sorted(
        findings,
        key=lambda f: (
            SEV_ORDER.get(f.get("severity"), 9),
            str(f.get("host", "")),
            int(f.get("port", 0) or 0),
            str(f.get("name", "")),
        ),
    )


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item)]
    return [str(value)]


def build_csv(findings):
    sanitized = _sanitize_findings(findings)
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(
        buffer,
        fieldnames=CSV_FIELDS,
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for finding in _sorted_findings(sanitized):
        public = _public_finding(finding)
        writer.writerow({
            "key": public.get("key", ""),
            "host": public.get("host", ""),
            "port": public.get("port", ""),
            "category": public.get("category", ""),
            "name": public.get("name", ""),
            "severity": public.get("severity", ""),
            "status": public.get("status", ""),
            "confidence": public.get("confidence", ""),
            "capability": public.get("capability", ""),
            "cvss": public.get("cvss", 0),
            "source_action": public.get("source_action", ""),
            "phases": ",".join(sorted(_as_list(public.get("phases")))),
            "description": public.get("description", ""),
            "remediation": public.get("remediation", ""),
            "references": " | ".join(_as_list(public.get("references"))),
            "evidence": json.dumps(
                public.get("evidence") or {},
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ),
        })
    return verify_report_safety(buffer.getvalue(), "CSV report")


def _sarif_rule_id(finding):
    raw = "/".join(
        part for part in (
            str(finding.get("category", "")).strip(),
            str(finding.get("name", "")).strip(),
        )
        if part
    )
    slug = re.sub(r"[^A-Za-z0-9._/-]+", "-", raw).strip("-/")
    return f"pentx/{slug or 'finding'}"


def build_sarif(findings, target=""):
    sanitized = _sanitize_findings(findings)
    rules = {}
    results = []
    for finding in _sorted_findings(sanitized):
        public = _public_finding(finding)
        rule_id = _sarif_rule_id(public)
        severity = str(public.get("severity", "Info"))
        if rule_id not in rules:
            rule = {
                "id": rule_id,
                "name": str(public.get("name") or public.get("category") or "Finding"),
                "shortDescription": {
                    "text": str(
                        public.get("description")
                        or public.get("name")
                        or "PentX finding"
                    )
                },
                "properties": {
                    "category": str(public.get("category", "")),
                },
            }
            links = [
                item for item in _as_list(public.get("references"))
                if item.startswith(("http://", "https://"))
            ]
            if links:
                rule["helpUri"] = links[0]
            rules[rule_id] = rule
        host = str(public.get("host") or target or "target")
        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVEL.get(severity, "note"),
            "message": {
                "text": str(
                    public.get("description")
                    or f"{public.get('name', 'Finding')} on {host}:{public.get('port', 0)}"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": host},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "severity": severity,
                "status": str(public.get("status", "")),
                "confidence": public.get("confidence", 0.0),
                "cvss": public.get("cvss", 0),
                "category": str(public.get("category", "")),
                "source_action": str(public.get("source_action", "")),
                "port": int(public.get("port", 0) or 0),
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pentx",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "properties": {
                "target": str(target or ""),
                "generatedAt": datetime.now(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            },
        }],
    }
    verify_report_safety(
        json.dumps(sarif, sort_keys=True, default=str),
        "SARIF report",
    )
    return sarif


def severity_counts(findings):
    c = {}
    for f in findings:
        severity = str(f.get("severity", "Unknown"))
        c[severity] = c.get(severity, 0) + 1
    return c


def status_counts(findings):
    c = {}
    for f in findings:
        status = str(f.get("status", "Unknown"))
        c[status] = c.get(status, 0) + 1
    return c


def _impact_from_finding(finding):
    impact = None
    for key in ("business_impact", "impact", "business_context"):
        value = finding.get(key)
        if isinstance(value, dict):
            impact = copy.deepcopy(value)
            break
        if isinstance(value, str) and value.strip():
            impact = {"impact_label": value.strip()}
            break
    if impact is None:
        risk = finding.get("risk")
        if isinstance(risk, dict):
            for key in ("business_impact", "impact", "business_context"):
                value = risk.get(key)
                if isinstance(value, dict):
                    impact = copy.deepcopy(value)
                    break
    direct_keys = (
        "impact_label", "low", "high", "currency", "unit", "source",
        "source_date", "date", "region", "model_id", "version", "assumptions",
        "limitations", "notes", "range",
    )
    direct = {
        key: finding[key]
        for key in direct_keys
        if key in finding and finding[key] not in (None, "")
    }
    if impact is None:
        impact = direct if direct else {}
    else:
        for key, value in direct.items():
            impact.setdefault(key, value)
    raw_label = impact.get("impact_label") or impact.get("label") or ""
    label = str(raw_label).strip()
    canonical = {item.lower(): item for item in IMPACT_LABELS}
    label = canonical.get(label.lower(), "Not-Quantified")
    normalized = dict(impact)
    normalized["impact_label"] = label
    return normalized


def _format_impact_range(impact):
    if impact.get("impact_label") == "Not-Quantified":
        return ""
    low = impact.get("low")
    high = impact.get("high")
    if low is None and high is None:
        raw_range = impact.get("range")
        if isinstance(raw_range, (list, tuple)) and len(raw_range) == 2:
            low, high = raw_range[0], raw_range[1]
        elif isinstance(raw_range, dict):
            low = raw_range.get("low", raw_range.get("min"))
            high = raw_range.get("high", raw_range.get("max"))
        elif isinstance(raw_range, str) and raw_range.strip():
            return raw_range.strip()
    if low is None and high is None:
        value = impact.get("value")
        if value is not None and str(value).strip():
            low = high = value
    if low is None and high is None:
        return ""
    currency = str(impact.get("currency") or "").strip()
    unit = str(impact.get("unit") or "").strip()
    if low is not None and high is not None:
        range_text = f"{low}–{high}"
    elif low is not None:
        range_text = f">={low}"
    else:
        range_text = f"<={high}"
    parts = []
    if currency:
        parts.append(currency)
    parts.append(range_text)
    if unit:
        parts.append(unit)
    return " ".join(parts)


def _describe_impact(finding):
    impact = _impact_from_finding(finding)
    label = impact["impact_label"]
    if label == "Not-Quantified":
        return "Not-Quantified", impact
    pieces = [label]
    range_text = _format_impact_range(impact)
    if range_text:
        pieces.append(f"range={range_text}")
    for field in ("source", "source_date", "region", "model_id", "version"):
        value = impact.get(field)
        if value in (None, "") and field == "source_date":
            value = impact.get("date")
        if value not in (None, ""):
            pieces.append(f"{field}={value}")
    return "; ".join(pieces), impact


def _ordered_status_summary(findings):
    counts = status_counts(findings)
    ordered = list(CORE_STATUSES)
    ordered.extend([status for status in LEGACY_STATUSES if counts.get(status, 0)])
    return [(status, counts.get(status, 0)) for status in ordered]


def build_markdown(findings, target, out_dir):
    sanitized = _sanitize_findings(findings)
    sanitized = sorted(
        sanitized,
        key=lambda f: (
            SEV_ORDER.get(f.get("severity"), 9),
            str(f.get("host", "")),
            int(f.get("port", 0) or 0),
            str(f.get("name", "")),
        ),
    )
    md = []
    md.append(f"# VAPT Technical Report — {_md_safe(target)}")
    md.append(f"\n**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ")
    md.append(f"**Total findings:** {len(sanitized)}  ")
    sc = severity_counts(sanitized)
    st = status_counts(sanitized)
    md.append(f"**Severity:** {_md_safe(sc)}  ")
    md.append(f"**Status:** {_md_safe(st)}\n")

    md.append("## Executive Summary\n")
    md.append(
        f"- {sc.get('Critical',0)} Critical, {sc.get('High',0)} High, "
        f"{sc.get('Medium',0)} Medium, {sc.get('Low',0)} Low, "
        f"{sc.get('Info',0)} Informational."
    )
    for status, count in _ordered_status_summary(sanitized):
        md.append(f"- {status}: {count}")
    md.append("")

    md.append("## Findings by Severity\n")
    cur = None
    for raw_finding in sanitized:
        f = _public_finding(raw_finding)
        if f["severity"] != cur:
            cur = f["severity"]
            md.append(f"\n### {cur}\n")
        md.append(
            f"#### [{_md_safe(f['status'])}] {_md_safe(f['name'])} — "
            f"{_md_safe(f['host'])}:{_md_safe(f['port'])} ({_md_safe(f['category'])})\n"
        )
        md.append(
            f"- **Severity:** {_md_safe(f['severity'])} (CVSS {_md_safe(f.get('cvss',0))})\n"
        )
        md.append(
            f"- **Status:** {_md_safe(f['status'])} "
            f"(confidence {_md_safe(f.get('confidence',0))})\n"
        )
        md.append(f"- **Description:** {_md_safe(f.get('description',''))}\n")
        if f.get('references'):
            references = ", ".join(_md_safe(item) for item in _as_list(f.get('references')))
            md.append("- **References:** " + references + "\n")
        _, artifact = findings_schema.locate_evidence_artifact(f)
        if isinstance(artifact, dict):
            checksum = artifact.get("artifact_sha256") or artifact.get("sha256") or ""
            path = artifact.get("artifact_path") or artifact.get("path") or ""
            md.append(
                f"- **Evidence reference:** sha256={_md_safe(checksum)} "
                f"path={_md_safe(path or '(inline)')}\n"
            )
        md.append(
            "- **Evidence:**\n```json\n"
            + _md_safe(json.dumps(f.get('evidence', {}), indent=2, default=str))
            + "\n```\n"
        )
        if f.get('poc_request') or f.get('poc_response'):
            md.append("\n**Proof of Concept**\n")
            if f.get('poc_request'):
                md.append(
                    "Request:\n```http\n" + _md_safe(str(f['poc_request'])) + "\n```\n"
                )
            if f.get('poc_response'):
                md.append(
                    "Response:\n```\n" + _md_safe(str(f['poc_response'])[:4000]) + "\n```\n"
                )
        if f.get('remediation'):
            md.append(f"\n- **Remediation:** {_md_safe(f['remediation'])}\n")
        md.append("\n---\n")
    return verify_report_safety("\n".join(md), "Markdown report")


def build_html(findings, target, out_dir, md_text):
    sanitized = _sanitize_findings(findings)
    sanitized = sorted(
        sanitized,
        key=lambda f: (
            SEV_ORDER.get(f.get("severity"), 9),
            str(f.get("host", "")),
            int(f.get("port", 0) or 0),
            str(f.get("name", "")),
        ),
    )
    sc = severity_counts(sanitized)
    st = status_counts(sanitized)
    status_items = "".join(
        f"<span class=\"status-chip\">{_esc(status)}: <b>{count}</b></span> "
        for status, count in _ordered_status_summary(sanitized)
    )
    poc_html = []
    for raw_finding in sanitized:
        f = _public_finding(raw_finding)
        has_poc = bool(f.get('poc_request') or f.get('poc_response'))
        severity_raw = str(f.get('severity', 'Info'))
        severity_class = SEVERITY_CLASSES.get(severity_raw.lower(), "info")
        severity = _esc(severity_raw)
        status = _esc(f.get('status', ''))
        name = _esc(f.get('name', ''))
        host = _esc(f.get('host', ''))
        port = _esc(f.get('port', ''))
        cvss = _esc(f.get('cvss', 0))
        description = _esc(f.get('description', ''))
        remediation = _esc(f.get('remediation', ''))
        request_block = ""
        if f.get('poc_request'):
            request_block = (
                f"<pre class=\"poc\">"
                f"{_esc(str(f.get('poc_request', '')))}</pre>"
            )
        response_block = ""
        if f.get('poc_response'):
            response_block = (
                f"<pre class=\"resp\">{_esc(str(f.get('poc_response', ''))[:4000])}</pre>"
            )
        poc_label = "<h4>Proof of Concept</h4>" if has_poc else ""
        poc_html.append(
            f"""
<div class="finding">
  <h3>[{status}] {name} <small>{host}:{port}</small></h3>
  <div class="sev {severity_class}">{severity} (CVSS {cvss})</div>
  {poc_label}
  <p>{description}</p>
  {request_block}
  {response_block}
  <p><b>Remediation:</b> {remediation}</p>
</div>"""
        )

    safe_target = _esc(target)
    safe_generated = _esc(datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))
    safe_md_source = findings_schema.redact_text(md_text or "")
    try:
        safe_md = _esc(html.unescape(safe_md_source))
    except Exception as exc:
        raise ReportRedactionError("unable to escape embedded markdown") from exc
    style = """
 *{box-sizing:border-box}
 html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
 body{font-family:Segoe UI,system-ui,-apple-system,Arial,sans-serif;margin:0 auto;padding:clamp(1rem,3vw,2rem);color:#222;max-width:1200px;line-height:1.6;background:#fff}
 h1{color:#1a237e;font-size:clamp(1.4rem,4vw,2rem);word-break:break-word}
 h2{font-size:clamp(1.15rem,3vw,1.5rem)} h3{font-size:clamp(1rem,2.5vw,1.2rem);word-break:break-word}
 .summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:.75rem}
 .card{padding:.6rem .9rem;border-radius:8px;background:#f5f5f5;text-align:center;min-height:44px;display:flex;flex-direction:column;justify-content:center;word-break:break-word}
 .sev{display:inline-block;padding:.25rem .6rem;border-radius:4px;color:#fff;font-weight:700;font-size:.85rem}
 .critical{background:#b71c1c} .high{background:#e65100} .medium{background:#f9a825;color:#222}
 .low{background:#1976d2} .info{background:#607d8b}
 .finding{border:1px solid #ddd;border-radius:10px;padding:clamp(.75rem,2vw,1.25rem);margin:1rem 0;overflow:hidden}
 .finding small{word-break:break-all}
 .status-chip{display:inline-block;margin:.2rem .35rem .2rem 0;padding:.15rem .45rem;border:1px solid #ddd;border-radius:4px;font-size:.85rem}
 pre{background:#1e1e1e;color:#d4d4d4;padding:1rem;overflow-x:auto;overflow-y:hidden;border-radius:8px;font-size:clamp(.75rem,1.8vw,.85rem);max-width:100%;white-space:pre-wrap;word-break:break-all;overflow-wrap:anywhere;-webkit-overflow-scrolling:touch}
 pre.resp{max-height:320px;overflow-y:auto}
 @media (max-width:1024px){ body{max-width:100%} .summary{grid-template-columns:repeat(3,1fr)} }
 @media (max-width:768px){ .summary{grid-template-columns:repeat(2,1fr)} .finding{border-radius:8px} }
 @media (max-width:480px){ .summary{grid-template-columns:repeat(2,1fr);gap:.5rem} .card{padding:.5rem;font-size:.9rem} .sev{font-size:.8rem} pre{padding:.75rem} }
 @media (prefers-color-scheme: dark){ body{background:#121212;color:#e0e0e0} .card{background:#1e1e1e} .finding{border-color:#333;background:#1a1a1a} pre[style*="background:#fff"]{background:#1e1e1e !important;color:#e0e0e0 !important} }
"""
    output = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>VAPT Report — {safe_target}</title>
<style>{style}</style></head><body>
<h1>VAPT Report — {safe_target}</h1>
<p><b>Generated:</b> {safe_generated}</p>
<div class="summary">
  <div class="card">Total: <b>{len(sanitized)}</b></div>
  <div class="card critical">Critical: <b>{sc.get('Critical',0)}</b></div>
  <div class="card high">High: <b>{sc.get('High',0)}</b></div>
  <div class="card medium">Medium: <b>{sc.get('Medium',0)}</b></div>
  <div class="card low">Low: <b>{sc.get('Low',0)}</b></div>
  <div class="card info">Info: <b>{sc.get('Info',0)}</b></div>
</div>
<p class="status-summary">{status_items}</p>
<h2>Detailed Findings &amp; Proof-of-Concept</h2>
{''.join(poc_html) if poc_html else '<p>No findings recorded.</p>'}
<hr><h2>Full Technical Report (Markdown)</h2>
<pre class="md-embed" style="background:#fff;color:#222;white-space:pre-wrap;word-break:break-word;max-width:100%;overflow-x:auto">{safe_md}</pre>
</body></html>"""
    return verify_report_safety(output, "HTML report")


_EXEC_FINDING_LIMIT = 8
_EXEC_ACTION_OUTCOMES = (
    "Executed",
    "Compensated",
    "Simulated",
    "Suspended",
    "Denied",
    "Compensation-Failed",
)
_STATUS_CLASSES = {
    "confirmed": "ok",
    "executed": "ok",
    "compensated": "ok",
    "simulated": "warn",
    "suspected": "warn",
    "suspended": "warn",
    "denied": "bad",
    "compensation-failed": "bad",
}


def _redact_context_value(value):
    try:
        return findings_schema.redact_text("" if value is None else str(value))
    except findings_schema.SecretRedactionError as exc:
        raise ReportRedactionError(
            f"unable to redact executive summary context: {exc}"
        ) from exc


def _clean_context_text(value):
    return " ".join(_redact_context_value(value).split())


def _context_merged(context):
    if not isinstance(context, dict):
        return {}
    merged = {}
    nested = context.get("mission")
    if isinstance(nested, dict):
        merged.update(nested)
    merged.update(context)
    return merged


def _context_items(value):
    if value is None or value == "" or value == []:
        return []
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            if item is None or item == "" or item == [] or item == {}:
                continue
            if isinstance(item, (list, tuple, set)):
                rendered = ", ".join(_redact_context_value(part) for part in item)
            else:
                rendered = _redact_context_value(item)
            items.append(f"{_redact_context_value(key)}: {rendered}")
        return items
    if isinstance(value, (list, tuple, set)):
        items = []
        for item in value:
            if isinstance(item, dict):
                pieces = []
                for key, part in item.items():
                    if part is None or part == "" or part == [] or part == {}:
                        continue
                    pieces.append(
                        f"{_redact_context_value(key)}={_redact_context_value(part)}"
                    )
                if pieces:
                    items.append("; ".join(pieces))
            elif item is not None and item != "":
                items.append(_redact_context_value(item))
        return items
    text = _redact_context_value(value)
    return [text] if text else []


def _dedupe(items):
    seen = set()
    result = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _context_scope(context, target):
    raw = context.get("scope")
    if raw is None or raw == "" or raw == [] or raw == {}:
        raw = context.get("scope_context")
    roots = []
    excluded = []
    quarantined = []
    ports = []
    source = ""
    if isinstance(raw, dict):
        roots = _context_items(
            raw.get("scope") or raw.get("roots") or raw.get("in_scope") or []
        )
        excluded = _context_items(
            raw.get("excluded") or raw.get("exclude") or raw.get("exclusions") or []
        )
        quarantined = _context_items(
            raw.get("quarantined") or raw.get("quarantine") or []
        )
        ports = _context_items(raw.get("ports") or [])
        source = _clean_context_text(raw.get("source") or "")
    else:
        roots = _context_items(raw)
    if not roots:
        roots = [_clean_context_text(target or "target")]
    return {
        "roots": roots,
        "excluded": excluded,
        "quarantined": quarantined,
        "ports": ports,
        "source": source,
    }


def _context_scope_rows(context, target):
    scope = _context_scope(context, target)
    rows = [("Scope", ", ".join(scope["roots"]))]
    if scope["excluded"]:
        rows.append(("Excluded", ", ".join(scope["excluded"])))
    if scope["quarantined"]:
        rows.append(("Quarantined/visible", ", ".join(scope["quarantined"])))
    if scope["ports"]:
        rows.append(("Ports", ", ".join(scope["ports"])))
    if scope["source"]:
        rows.append(("Scope source", scope["source"]))
    auth = context.get("authorization")
    if auth is None:
        auth = context.get("human_authorization")
    if isinstance(auth, dict):
        summary = _clean_context_text(auth.get("summary") or "")
        status = _clean_context_text(auth.get("status") or "")
        revoked = _clean_context_text(auth.get("revoked_at") or "")
        if summary:
            rows.append(("Authorization", summary))
        elif status or revoked:
            rows.append(
                (
                    "Authorization status",
                    status or ("Revoked" if revoked else "Recorded"),
                )
            )
        for label, key in (
            ("Approval ID", "approval_id"),
            ("Operator", "operator"),
            ("Authorized scope", "scope"),
            ("Authorized actions", "actions"),
            ("Authorization source", "source"),
            ("Approved at", "approved_at"),
            ("Revoked at", "revoked_at"),
        ):
            value = auth.get(key)
            if isinstance(value, (list, tuple, set)):
                rendered = ", ".join(_redact_context_value(item) for item in value)
            else:
                rendered = _clean_context_text(value or "")
            if rendered:
                rows.append((label, rendered))
    elif auth not in (None, ""):
        rows.append(("Authorization", _clean_context_text(auth)))
    else:
        rows.append(
            (
                "Authorization",
                "Not supplied in summary inputs; findings and actions remain "
                "limited to the recorded mission scope and authorization decisions.",
            )
        )
    mandate = context.get("mandate")
    if isinstance(mandate, dict):
        for label, key in (
            ("Mandate ID", "mandate_id"),
            ("Mandate status", "status"),
            ("Mandate expires", "expires_at"),
        ):
            value = _clean_context_text(mandate.get(key) or "")
            if value:
                rows.append((label, value))
    for label, key in (
        ("Mission ID", "mission_id"),
        ("Session", "session_id"),
        ("Mission status", "status"),
        ("Goal", "goal"),
        ("Stop reason", "stop_reason"),
        ("Mandate ID", "mandate_id"),
        ("Mandate status", "mandate_status"),
        ("Mandate expires", "mandate_expires_at"),
    ):
        value = _clean_context_text(context.get(key) or "")
        if value:
            rows.append((label, value))
    branch = _clean_context_text(context.get("branch_id") or "")
    branch_state = _clean_context_text(context.get("branch_state") or "")
    if branch or branch_state:
        rendered = branch or "(branch)"
        if branch_state:
            rendered += f" ({branch_state})"
        rows.append(("Branch", rendered))
    budget = context.get("budget")
    if budget is not None and budget != "":
        rendered = "; ".join(_context_items(budget))
        if rendered:
            rows.append(("Budget", rendered))
    flags = []
    if context.get("safe_mode"):
        flags.append("safe mode enabled")
    if context.get("no_exploit"):
        flags.append("exploit actions disabled")
    if flags:
        rows.append(("Safety controls", ", ".join(flags)))
    return rows


def _normalize_action_outcomes(value):
    if not isinstance(value, dict):
        return []
    counts = {}
    for outcome, count in value.items():
        try:
            numeric = int(count)
        except (TypeError, ValueError):
            continue
        if numeric:
            counts[_redact_context_value(outcome)] = numeric
    ordered = list(_EXEC_ACTION_OUTCOMES)
    ordered.extend(sorted(name for name in counts if name not in ordered))
    return [(name, counts[name]) for name in ordered if name in counts]


def _evidence_summary(finding):
    _, artifact = findings_schema.locate_evidence_artifact(finding)
    if isinstance(artifact, dict):
        parts = []
        checksum = (
            artifact.get("artifact_sha256")
            or artifact.get("sha256")
            or artifact.get("hash")
            or ""
        )
        if checksum:
            parts.append(f"sha256={checksum}")
        path = artifact.get("artifact_path") or artifact.get("path") or ""
        if path:
            parts.append(f"path={path}")
        tool = artifact.get("tool") or ""
        tool_version = artifact.get("tool_version") or ""
        if tool:
            parts.append(
                f"tool={tool}{('/' + str(tool_version)) if tool_version else ''}"
            )
        if artifact.get("timestamp"):
            parts.append(f"timestamp={artifact.get('timestamp')}")
        if artifact.get("mission_id") or artifact.get("action_id"):
            parts.append(
                f"mission={artifact.get('mission_id', '')}/"
                f"action={artifact.get('action_id', '')}"
            )
        return "artifact: " + ("; ".join(parts) or "metadata recorded")
    evidence = finding.get("evidence")
    if isinstance(evidence, dict) and evidence:
        return "no replayable artifact; inline evidence is not confirmable"
    return "no replayable artifact"


def _impact_metadata(impact):
    parts = []
    for field in ("source", "source_date", "region", "model_id", "version"):
        value = impact.get(field)
        if value in (None, "") and field == "source_date":
            value = impact.get("date")
        if value not in (None, ""):
            parts.append(f"{field}={value}")
    return parts


def _exec_summary_model(sanitized, target, context=None):
    ctx = _context_merged(context)
    rows = []
    gaps = []
    uncertainties = []
    assumptions = set()
    limitations = set()
    for raw_finding in _sorted_findings(sanitized):
        f = _public_finding(raw_finding)
        impact_text, impact = _describe_impact(f)
        label = impact["impact_label"]
        range_text = _format_impact_range(impact)
        status = str(f.get("status", "Unknown"))
        name = str(f.get("name", "Finding"))
        host = str(f.get("host", ""))
        port = str(f.get("port", ""))
        location = f"{host}:{port}" if port else host
        evidence_text = _evidence_summary(f)
        if status == "Confirmed" and not evidence_text.startswith("artifact:"):
            status = "Suspected"
            evidence_text = "no replayable artifact; confirmed status not allowed"
            gaps.append(
                f"{name} on {location} — Confirmed without replayable artifact "
                "(downgraded to Suspected)"
            )
        impact_meta = _impact_metadata(impact)
        rows.append(
            {
                "name": name,
                "host": host,
                "port": port,
                "location": location,
                "severity": str(f.get("severity", "Unknown")),
                "status": status,
                "confidence": f.get("confidence", 0),
                "description": str(f.get("description", "")),
                "evidence": evidence_text,
                "impact_label": label,
                "impact_text": impact_text,
                "range_text": range_text,
                "impact_meta": impact_meta,
            }
        )
        if label == "Not-Quantified":
            gaps.append(f"{name} on {location} — Not-Quantified")
        elif label == "Model-Based-Estimate":
            missing = [
                field
                for field in ("source", "source_date", "region")
                if impact.get(field) in (None, "")
                and not (
                    field == "source_date"
                    and impact.get("date") not in (None, "")
                )
            ]
            if not range_text:
                missing.append("range")
            if missing:
                gaps.append(
                    f"{name} — Model-Based-Estimate missing " + ", ".join(missing)
                )
        for item in _as_list(impact.get("assumptions")):
            assumptions.add(_redact_context_value(item))
        for item in _as_list(impact.get("limitations")):
            limitations.add(_redact_context_value(item))
        if status in (
            "Suspected",
            "Simulated",
            "Suspended",
            "Denied",
            "Executed",
            "Compensated",
            "Compensation-Failed",
        ):
            uncertainties.append(
                f"{name} on {location}: status {status} (not a confirmed finding)"
            )
    if not sanitized:
        gaps.append("No findings recorded (Not-Quantified)")
    gaps.extend(_context_items(ctx.get("data_gaps")))
    uncertainties.extend(_context_items(ctx.get("uncertainties")))
    suspension = ctx.get("suspension")
    if suspension:
        if isinstance(suspension, dict):
            reason = (
                suspension.get("reason")
                or suspension.get("reason_code")
                or suspension.get("state")
                or "branch suspension recorded"
            )
            uncertainties.append(f"Branch suspension: {_redact_context_value(reason)}")
        else:
            uncertainties.append(
                f"Branch suspension: {_redact_context_value(suspension)}"
            )
    breaker = ctx.get("circuit_breaker")
    if isinstance(breaker, dict) and breaker:
        state = breaker.get("state") or breaker.get("status") or ""
        reason = breaker.get("reason") or breaker.get("reason_code") or ""
        if state or reason:
            uncertainties.append(
                "Circuit breaker: "
                + "; ".join(
                    part
                    for part in (
                        _clean_context_text(state),
                        _clean_context_text(reason),
                    )
                    if part
                )
            )
    contradictions = _context_items(ctx.get("conflicts"))
    confidence = _context_items(ctx.get("confidence"))
    degraded = _context_items(ctx.get("degraded"))
    limitations.update(_context_items(ctx.get("limitations")))
    assumptions.update(_context_items(ctx.get("assumptions")))
    return {
        "target": _clean_context_text(target or "target"),
        "severity": severity_counts(sanitized),
        "statuses": _ordered_status_summary(sanitized),
        "count": len(sanitized),
        "rows": rows,
        "scope_rows": _context_scope_rows(ctx, target),
        "action_outcomes": _normalize_action_outcomes(ctx.get("action_outcomes")),
        "gaps": _dedupe(gaps),
        "uncertainties": _dedupe(uncertainties),
        "conflicts": _dedupe(contradictions),
        "confidence": _dedupe(confidence),
        "degraded": _dedupe(degraded),
        "assumptions": sorted(assumptions),
        "limitations": sorted(limitations),
    }


def _exec_summary_text(sanitized, target, context=None):
    model = _exec_summary_model(sanitized, target, context)
    sc = model["severity"]
    lines = []
    safe_target = _md_safe(model["target"])
    lines.append(f"# VAPT Executive Summary — {safe_target}\n")
    lines.append(f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d')}\n")
    lines.append("\n## Scope and Authorization\n")
    for label, value in model["scope_rows"]:
        lines.append(f"- **{_md_safe(label)}:** {_md_safe(value)}\n")
    lines.append(
        "- **Evidence policy:** Confirmed findings require a replayable artifact; "
        "raw evidence stays local and is referenced after redaction.\n"
    )
    lines.append("\n## Risk Posture\n")
    lines.append(
        f"- Critical: {sc.get('Critical',0)} | High: {sc.get('High',0)} | "
        f"Medium: {sc.get('Medium',0)} | Low: {sc.get('Low',0)} | "
        f"Info: {sc.get('Info',0)}\n"
    )
    lines.append("\n## Status Summary\n")
    for status, count in model["statuses"]:
        lines.append(f"- {status}: {count}\n")
    lines.append("\n## Action Outcomes\n")
    if model["action_outcomes"]:
        lines.append("| Outcome | Count |\n|---|---|\n")
        for outcome, count in model["action_outcomes"]:
            lines.append(f"| `{_md_safe(outcome)}` | {count} |\n")
    else:
        lines.append("- none recorded.\n")
    lines.append("\n## Business Impact\n")
    if model["rows"]:
        for row in model["rows"]:
            lines.append(
                f"- **{_md_safe(row['name'])}** on {_md_safe(row['host'])}:"
                f"{_md_safe(row['port'])} [{_md_safe(row['status'])}] — "
                f"{_md_safe(row['impact_text'])}\n"
            )
    else:
        lines.append("- Not-Quantified: no findings were recorded.\n")
    lines.append("\n## Uncertainties and Conflicts\n")
    uncertainty_items = (
        model["uncertainties"]
        + model["conflicts"]
        + [f"Confidence: {item}" for item in model["confidence"]]
        + model["degraded"]
    )
    if uncertainty_items:
        for item in uncertainty_items:
            lines.append(f"- {_md_safe(item)}\n")
    else:
        lines.append("- None identified.\n")
    lines.append("\n## Data Gaps and Not-Quantified Items\n")
    if model["gaps"]:
        for gap in model["gaps"]:
            lines.append(f"- {_md_safe(gap)}\n")
    else:
        lines.append("- None identified.\n")
    lines.append("\n## Assumptions and Limitations\n")
    base_assumptions = [
        "Business impact values labeled Operator-Provided override model estimates.",
        "Model-Based-Estimate values must retain their source, date, region, and range.",
        "Unmapped or unavailable impact is shown as Not-Quantified, never as zero.",
        "Finding statuses are preserved from evidence validation and are not relabeled.",
    ]
    for line in base_assumptions:
        lines.append(f"- {line}\n")
    for item in model["assumptions"]:
        lines.append(f"- Assumption: {_md_safe(item)}\n")
    for item in model["limitations"]:
        lines.append(f"- Limitation: {_md_safe(item)}\n")
    lines.append("\n## Key Risks\n")
    if model["rows"]:
        for row in model["rows"][:5]:
            lines.append(
                f"- **{_md_safe(row['severity'])}** "
                f"[{_md_safe(row['status'])}] — "
                f"{_md_safe(row['name'])} on {_md_safe(row['host'])}:"
                f"{_md_safe(row['port'])}: "
                f"{_md_safe(row['description'][:120])} "
                f"(Impact: {_md_safe(row['impact_text'])})\n"
            )
    else:
        lines.append("- No findings recorded.\n")
    lines.append("\n## Recommended Actions\n")
    lines.append("1. Remediate confirmed Critical/High findings with verified evidence first.\n")
    lines.append("2. Validate suspected findings and simulated or denied items manually.\n")
    lines.append("3. Provide operator impact data for all Not-Quantified items.\n")
    lines.append("4. Implement security headers, input validation, and egress filtering.\n")
    return "".join(lines)


def _html_list(items, empty_text):
    if not items:
        return f'<p class="muted">{_esc(empty_text)}</p>'
    return (
        '<ul class="tight">'
        + "".join(f"<li>{_esc(item)}</li>" for item in items)
        + "</ul>"
    )


def _render_exec_summary_html(model):
    target = model["target"]
    safe_target = _esc(target)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    scope_rows = "".join(
        f"<dt>{_esc(label)}</dt><dd>{_esc(value)}</dd>"
        for label, value in model["scope_rows"]
    )
    status_chips = "".join(
        f'<span class="chip"><b>{_esc(status)}</b> {count}</span>'
        for status, count in model["statuses"]
    )
    action_outcomes = ""
    if model["action_outcomes"]:
        action_outcomes = (
            '<p class="inline-note"><b>Action outcomes:</b> '
            + " | ".join(
                f"{_esc(outcome)}: {count}"
                for outcome, count in model["action_outcomes"]
            )
            + "</p>"
        )
    display_rows = model["rows"][:_EXEC_FINDING_LIMIT]
    if display_rows:
        finding_rows = []
        for row in display_rows:
            sev_class = SEVERITY_CLASSES.get(row["severity"].lower(), "info")
            status_class = _STATUS_CLASSES.get(row["status"].lower(), "other")
            finding_rows.append(
                "<tr>"
                f'<td><span class="sev {sev_class}">{_esc(row["severity"])}</span></td>'
                f'<td><span class="status {status_class}">{_esc(row["status"])}</span></td>'
                f'<td><b>{_esc(row["name"])}</b><br><span class="muted">'
                f'{_esc(row["location"])}</span><br><span class="desc">'
                f'{_esc(row["description"][:160])}</span></td>'
                f'<td>{_esc(row["confidence"])}</td>'
                f'<td class="evidence">{_esc(row["evidence"])}</td>'
                "</tr>"
            )
        findings_html = (
            '<table class="findings"><thead><tr>'
            "<th>Severity</th><th>Status</th><th>Finding</th>"
            "<th>Confidence</th><th>Evidence status</th>"
            "</tr></thead><tbody>"
            + "".join(finding_rows)
            + "</tbody></table>"
        )
        if len(model["rows"]) > len(display_rows):
            findings_html += (
                f'<p class="muted">Showing {len(display_rows)} of '
                f'{len(model["rows"])} findings; full inventory is in report.html.</p>'
            )
    else:
        findings_html = '<p class="muted">No findings recorded.</p>'
    impact_cards = []
    for row in display_rows:
        meta = "; ".join(row["impact_meta"]) or "no additional metadata"
        if row["impact_label"] == "Not-Quantified":
            range_html = (
                '<span class="range missing">Not-Quantified — no value inferred; '
                "never assumed zero</span>"
            )
        else:
            range_html = (
                f'<span class="range">{_esc(row["range_text"] or "(range not supplied)")}</span>'
            )
        impact_cards.append(
            '<div class="impact-item">'
            f'<div><b>{_esc(row["name"])}</b> '
            f'<span class="impact-label">{_esc(row["impact_label"])}</span></div>'
            f'<div>{range_html}</div>'
            f'<div class="muted">{_esc(meta)}</div>'
            "</div>"
        )
    if impact_cards:
        if len(model["rows"]) > len(display_rows):
            impact_cards.append(
                f'<div class="impact-item muted">'
                f'{len(model["rows"]) - len(display_rows)} additional findings '
                "listed in report.html.</div>"
            )
        impact_html = '<div class="impact-grid">' + "".join(impact_cards) + "</div>"
    else:
        impact_html = (
            '<p class="muted">Not-Quantified: no findings recorded; '
            "no business impact value inferred.</p>"
        )
    uncertainty_items = (
        model["uncertainties"]
        + model["conflicts"]
        + [f"Confidence: {item}" for item in model["confidence"]]
        + model["degraded"]
    )
    assumptions = [
        "Business impact labeled Operator-Provided overrides model estimates.",
        "Model-Based-Estimate retains source, date, region, and range.",
        "Unmapped impact is Not-Quantified, never zero.",
        "Finding statuses follow evidence validation and are not relabeled.",
    ] + model["assumptions"] + model["limitations"]
    style = """
 @page{size:A4 portrait;margin:9mm}
 *{box-sizing:border-box}
 html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 body{margin:0;background:#eef2f7;color:#172033;font-family:Segoe UI,system-ui,-apple-system,Arial,sans-serif;font-size:9.4px;line-height:1.34}
 .sheet{width:210mm;max-width:100%;min-height:297mm;margin:10px auto;padding:9mm;background:#fff;border:1px solid #d7deea;box-shadow:0 2px 14px rgba(15,23,42,.12)}
 header{display:flex;justify-content:space-between;gap:12px;align-items:flex-start;border-bottom:2px solid #1e3a8a;padding-bottom:6px;margin-bottom:7px}
 h1{font-size:18px;line-height:1.15;margin:1px 0 2px;color:#1e3a8a}
 .kicker{font-size:8px;letter-spacing:.12em;text-transform:uppercase;color:#475569;margin:0}
 .target{margin:0;font-size:10.5px;word-break:break-word}
 .meta{text-align:right;color:#475569;font-size:8.5px;white-space:nowrap}
 .metrics{display:grid;grid-template-columns:repeat(6,1fr);gap:4px;margin:6px 0}
 .metric{border:1px solid #d7deea;border-radius:5px;padding:4px 5px;text-align:center;background:#f8fafc}
 .metric b{display:block;font-size:13px;line-height:1.1;color:#0f172a}
 .metric span{font-size:7.5px;color:#475569;text-transform:uppercase;letter-spacing:.04em}
 .chips{display:flex;flex-wrap:wrap;gap:3px;margin:4px 0 6px}
 .chip{display:inline-block;border:1px solid #cbd5e1;border-radius:999px;padding:1px 6px;font-size:8px;background:#fff}
 .chip b{font-weight:700}
 .inline-note{margin:4px 0;color:#334155}
 .layout{display:grid;grid-template-columns:1fr 1fr;gap:8px}
 section{border:1px solid #d7deea;border-radius:6px;padding:6px 7px;margin:0 0 7px;break-inside:avoid;page-break-inside:avoid}
 section.wide{grid-column:1 / -1}
 h2{font-size:10.5px;margin:0 0 4px;color:#1e3a8a;border-bottom:1px solid #e2e8f0;padding-bottom:2px}
 dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:1px 6px;margin:0}
 dl.kv dt{font-weight:700;color:#334155}
 dl.kv dd{margin:0;word-break:break-word}
 table.findings{width:100%;border-collapse:collapse;font-size:8.2px;table-layout:fixed}
 table.findings th,table.findings td{border-bottom:1px solid #e2e8f0;padding:2px 3px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
 table.findings th{background:#f1f5f9;font-size:7.6px;text-transform:uppercase;letter-spacing:.03em}
 table.findings th:nth-child(1){width:10%} table.findings th:nth-child(2){width:12%}
 table.findings th:nth-child(3){width:22%} table.findings th:nth-child(4){width:9%}
 table.findings th:nth-child(5){width:47%}
 .sev{display:inline-block;color:#fff;border-radius:3px;padding:1px 4px;font-weight:700;font-size:7.5px}
 .critical{background:#991b1b}.high{background:#c2410c}.medium{background:#a16207}.low{background:#1d4ed8}.info{background:#475569}
 .status{font-weight:700;font-size:8px}
 .status.ok{color:#166534}.status.warn{color:#92400e}.status.bad{color:#991b1b}.status.other{color:#475569}
 .evidence{font-size:7.8px;color:#334155;word-break:break-word}
 .desc{font-size:7.8px;color:#334155;word-break:break-word}
 .impact-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:4px}
 .impact-item{border:1px solid #e2e8f0;border-radius:4px;padding:3px 5px;background:#f8fafc;break-inside:avoid}
 .impact-label{display:inline-block;font-size:7.6px;font-weight:700;border:1px solid #94a3b8;border-radius:3px;padding:0 4px;background:#fff}
 .range{font-weight:700;color:#0f172a;overflow-wrap:anywhere}
 .range.missing{color:#92400e}
 ul.tight{margin:0;padding-left:14px}
 ul.tight li{margin:0 0 2px}
 .muted{color:#64748b}
 footer{border-top:1px solid #cbd5e1;margin-top:5px;padding-top:4px;font-size:7.4px;color:#64748b;display:flex;justify-content:space-between;gap:8px}
 @media (max-width:760px){.sheet{width:100%;padding:12px}.layout{grid-template-columns:1fr}.metrics{grid-template-columns:repeat(3,1fr)}.impact-grid{grid-template-columns:1fr}.meta{white-space:normal}}
 @media print{body{background:#fff;font-size:8.8px}.sheet{width:auto;min-height:0;margin:0;padding:0;border:0;box-shadow:none} header{margin-bottom:5px} section{margin-bottom:5px;padding:4px 6px}.no-print{display:none}}
"""
    output = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Executive Summary — {safe_target}</title>
<style>{style}</style></head><body>
<main class="sheet">
<header>
  <div><p class="kicker">Pentx VAPT · Executive Summary</p>
  <h1>VAPT Executive Summary</h1>
  <p class="target"><b>Target:</b> {safe_target}</p></div>
  <div class="meta">Generated: {_esc(generated)}<br>Findings: {model["count"]}<br>One-page print view (A4)</div>
</header>
<div class="metrics">
  <div class="metric"><b>{model["count"]}</b><span>Total</span></div>
  <div class="metric"><b>{model["severity"].get("Critical", 0)}</b><span>Critical</span></div>
  <div class="metric"><b>{model["severity"].get("High", 0)}</b><span>High</span></div>
  <div class="metric"><b>{model["severity"].get("Medium", 0)}</b><span>Medium</span></div>
  <div class="metric"><b>{model["severity"].get("Low", 0)}</b><span>Low</span></div>
  <div class="metric"><b>{model["severity"].get("Info", 0)}</b><span>Info</span></div>
</div>
<div class="chips">{status_chips}</div>
{action_outcomes}
<div class="layout">
<section class="wide" id="scope-authorization">
  <h2>Scope and Authorization</h2>
  <dl class="kv">{scope_rows}</dl>
  <p class="inline-note"><b>Evidence policy:</b> Confirmed findings require a replayable artifact (SHA-256, tool, command, timestamp, mission/action ID, verified redaction); raw evidence stays local and is referenced after redaction.</p>
</section>
<section class="wide" id="findings-evidence">
  <h2>Findings and Evidence Status</h2>
  {findings_html}
</section>
<section class="wide" id="business-impact">
  <h2>Business Impact</h2>
  {impact_html}
</section>
<section id="uncertainties">
  <h2>Uncertainties and Conflicts</h2>
  {_html_list(uncertainty_items, "None identified.")}
</section>
<section id="data-gaps">
  <h2>Data Gaps and Not-Quantified Items</h2>
  {_html_list(model["gaps"], "None identified.")}
</section>
<section class="wide" id="assumptions-limitations">
  <h2>Assumptions and Limitations</h2>
  {_html_list(assumptions, "None identified.")}
</section>
</div>
<footer><span>Evidence artifacts remain local and access-controlled. Suspected, Simulated, Denied, and Not-Quantified items are never promoted to Confirmed.</span><span>pentx</span></footer>
</main>
</body></html>"""
    return output


def build_exec_summary(findings, target, context=None):
    sanitized = _sanitize_findings(findings)
    text = _exec_summary_text(sanitized, target, context=context)
    return verify_report_safety(text, "executive summary")


def build_exec_summary_html(findings, target, md_text=None, context=None):
    sanitized = _sanitize_findings(findings)
    if md_text is not None:
        _redact_context_value(md_text)
    model = _exec_summary_model(sanitized, target, context=context)
    output = _render_exec_summary_html(model)
    return verify_report_safety(output, "executive summary HTML")


def _safe_filename(value):
    raw = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "")).strip("._-")
    raw = raw.replace("..", "_")
    return raw[:120] or "finding"


def _load_mission_context(out):
    state_path = out / "mission" / "state.json"
    if not state_path.exists():
        return None
    try:
        raw = json.loads(state_path.read_text(errors="replace"))
        if not isinstance(raw, dict):
            return None
        from types import SimpleNamespace

        import mission_report

        return mission_report.build_executive_context(SimpleNamespace(**raw))
    except Exception:
        return None


def run(out_dir="output", target="", *, extra_patterns=None):
    out = Path(out_dir)
    dirs = sorted(glob.glob(str(out / "*")), key=os.path.getmtime)
    phase_dirs = [d for d in dirs if Path(d).name.startswith("phase")]
    findings = load_all(phase_dirs, extra_patterns=extra_patterns)
    if not findings:
        print("[!] No findings found; generating an empty mission report.")
    tgt = target or (findings[0]["host"] if findings else "target")
    public_findings = [_public_finding(finding) for finding in findings]
    for finding in public_findings:
        finding["phases"] = sorted(_as_list(finding.get("phases")))

    csv_text = build_csv(findings)
    sarif_text = json.dumps(build_sarif(findings, tgt), indent=2, default=str)
    md = build_markdown(findings, target=tgt, out_dir=out)
    html_text = build_html(findings, tgt, out, md)
    exec_context = _load_mission_context(out)
    exec_md = build_exec_summary(findings, tgt, context=exec_context)
    exec_html = build_exec_summary_html(
        findings, tgt, md_text=exec_md, context=exec_context
    )
    merged_json = json.dumps(public_findings, indent=2, default=str)

    poc_dir = out / "poc-full"
    poc_files = {}
    for f in public_findings:
        if f.get("poc_request") or f.get("poc_response"):
            safe_name = _safe_filename(f.get("name", "finding"))
            host_name = _safe_filename(f.get("host", "target"))
            port_name = _safe_filename(f.get("port", "0"))
            fn = poc_dir / f"poc-{host_name}-{port_name}-{safe_name}.txt"
            text = (
                f"=== {f.get('name', '')} [{f.get('status', '')}] ===\n"
                f"Host: {f.get('host', '')}:{f.get('port', '')}\n"
                f"Severity: {f.get('severity', '')}\n\n"
                f"--- REQUEST ---\n{f.get('poc_request', '')}\n\n"
                f"--- RESPONSE ---\n{str(f.get('poc_response', ''))[:5000]}\n"
            )
            poc_files[fn] = verify_report_safety(
                text, f"PoC file for {f.get('name', 'finding')}", extra_patterns
            )

    verify_report_safety(md, "Markdown report", extra_patterns)
    verify_report_safety(html_text, "HTML report", extra_patterns)
    verify_report_safety(exec_md, "executive summary", extra_patterns)
    verify_report_safety(exec_html, "executive summary HTML", extra_patterns)
    verify_report_safety(csv_text, "CSV report", extra_patterns)
    verify_report_safety(sarif_text, "SARIF report", extra_patterns)
    verify_report_safety(merged_json, "merged findings JSON", extra_patterns)
    verify_report_safety(tgt, "report target", extra_patterns)

    if poc_files:
        poc_dir.mkdir(parents=True, exist_ok=True)
        for path, content in poc_files.items():
            path.write_text(content)
    (out / "report.md").write_text(md)
    (out / "report.html").write_text(html_text)
    (out / "exec-summary.md").write_text(exec_md)
    (out / "exec-summary.html").write_text(exec_html)
    (out / "findings-merged.json").write_text(merged_json)
    (out / "findings.csv").write_text(csv_text)
    (out / "findings.sarif").write_text(sarif_text)
    print(
        f"[Phase 5] Report generated: {out/'report.html'}, {out/'report.md'}, "
        f"{out/'exec-summary.md'}"
    )
    print(f"           Exports: {out/'findings.csv'}, {out/'findings.sarif'}")
    print(
        f"           Total findings: {len(findings)}  "
        f"(Confirmed: {status_counts(findings).get('Confirmed',0)})"
    )


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "output")
