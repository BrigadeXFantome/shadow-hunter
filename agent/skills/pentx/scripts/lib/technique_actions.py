#!/usr/bin/env python3
"""Executable handlers for skill-pack technique actions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from pentx_common import FindingsStore, PHASE_DIRECTORIES, http_request


Handler = Callable[[str, Path, str, Any], None]


def _phase_dir(out_dir: Path, phase: int) -> Path:
    path = Path(out_dir) / PHASE_DIRECTORIES[phase]
    path.mkdir(parents=True, exist_ok=True)
    return path


def _context_store(directory: Path, context: Any, base_url: str) -> FindingsStore:
    store = FindingsStore(directory)
    if context is not None:
        store.set_evidence_context(context, target=base_url)
    return store


def _host(base_url: str) -> str:
    return urlparse(base_url).hostname or str(base_url)


def _port(base_url: str) -> int:
    parsed = urlparse(base_url)
    return parsed.port or (443 if parsed.scheme == "https" else 80)


def _assets(out_dir: Path, host: str) -> List[str]:
    path = Path(out_dir) / "phase1-recon" / "assets.txt"
    assets: List[str] = []
    if path.exists():
        assets = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    return assets or [host]


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str))


def _web_http_surface(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_vuln

    store = _context_store(_phase_dir(out_dir, 3), context, base_url)
    phase_vuln.security_headers(base_url, store)
    phase_vuln._weak_auth_checks(base_url, store)
    phase_vuln.auth_bypass_checks(base_url, store, _phase_dir(out_dir, 3))


def _web_tls_posture(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_vuln

    store = _context_store(_phase_dir(out_dir, 3), context, base_url)
    phase_vuln.tls_check(base_url, store)


def _web_auth_flow(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_vuln

    d = _phase_dir(out_dir, 3)
    store = _context_store(d, context, base_url)
    phase_vuln.jwt_analysis(base_url, store, d)
    phase_vuln.token_security_checks(base_url, store)
    phase_vuln.csrf_checks(base_url, store, d)


def _api_schema(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_recon

    d = _phase_dir(out_dir, 1)
    assets = _assets(out_dir, _host(base_url))
    phase_recon.api_discovery(d, base_url, assets)
    endpoint_path = d / "api-endpoints.txt"
    endpoints = []
    if endpoint_path.exists():
        endpoints = [line.strip() for line in endpoint_path.read_text().splitlines() if line.strip()]
    if endpoints:
        store = _context_store(d, context, base_url)
        store.add(
            _host(base_url),
            _port(base_url),
            "api",
            "api-endpoints-discovered",
            "Info",
            "Confirmed",
            {"count": len(endpoints), "sample": endpoints[:25]},
            f"{len(endpoints)} API endpoint(s) discovered from JavaScript",
            "Review exposed API endpoints and enforce authorization.",
            source_action="api.schema",
        )


def _api_authz(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_vuln

    d = _phase_dir(out_dir, 3)
    store = _context_store(d, context, base_url)
    phase_vuln.privilege_escalation_checks(base_url, store)
    phase_vuln.graphql_rpc_checks(base_url, store, d)


def _cloud_metadata(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_recon

    d = _phase_dir(out_dir, 1)
    store = _context_store(d, context, base_url)
    assets = _assets(out_dir, _host(base_url))
    phase_recon.cloud_metadata(d, assets, base_url)
    path = d / "cloud-metadata.txt"
    if not path.exists():
        return
    try:
        rows = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return
    sensitive = ("metadata", "instance-data", "user-data", "cloud-init", ".aws/")
    for row in rows if isinstance(rows, list) else []:
        candidate = str(row.get("path", ""))
        code = int(row.get("code", 0) or 0)
        if code != 200 or not any(marker in candidate.lower() for marker in sensitive):
            continue
        store.add(
            str(row.get("host") or _host(base_url)),
            _port(base_url),
            "cloud",
            f"cloud-metadata-{candidate.strip('/').replace('/', '-')}",
            "High",
            "Confirmed",
            dict(row),
            f"Cloud metadata endpoint exposed: {candidate}",
            "Block metadata endpoints at the edge and require authentication.",
            7.5,
            source_action="cloud.metadata",
        )
    buckets = d / "cloud-buckets.txt"
    if buckets.exists() and buckets.read_text().strip():
        store.add(
            _host(base_url),
            _port(base_url),
            "cloud",
            "cloud-bucket-candidate",
            "Info",
            "Potential",
            {"candidates": buckets.read_text().splitlines()[:10]},
            "Cloud storage bucket candidate discovered from the target domain",
            "Verify bucket ownership and access policy before relying on it.",
            source_action="cloud.metadata",
        )


def _cloud_storage(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    host = _host(base_url).strip(".").lower()
    candidates = [
        f"https://{host}.s3.amazonaws.com/",
        f"https://s3.amazonaws.com/{host}/",
        f"https://{host}.blob.core.windows.net/",
        f"https://storage.googleapis.com/{host}/",
    ]
    d = _phase_dir(out_dir, 2)
    store = _context_store(d, context, base_url)
    observed = []
    for url in candidates:
        request, response, code = http_request("GET", url, timeout=8)
        observed.append({"url": url, "status": code})
        if code == 200 and "AccessDenied" not in response[:2000]:
            store.add(
                host,
                _port(base_url),
                "cloud",
                f"public-cloud-bucket-{urlparse(url).netloc}",
                "High",
                "Potential",
                {"url": url, "status": code, "excerpt": response[:500]},
                f"Public cloud storage bucket reachable: {url}",
                "Restrict bucket access and verify ownership before exposure.",
                7.5,
                poc_request=request,
                poc_response=response[:2000],
                source_action="cloud.storage",
            )
    _write_json(d / "cloud-storage.json", observed)


def _infra_network_services(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_scan

    d = _phase_dir(out_dir, 2)
    store = _context_store(d, context, base_url)
    xml_path = phase_scan.nmap_scan(_host(base_url), phase_scan.DEFAULT_PORT_RANGE, d)
    phase_scan.parse_nmap(xml_path, store)


def _infra_remote_access(target: str, out_dir: Path, base_url: str, context: Any) -> None:
    import phase_scan

    d = _phase_dir(out_dir, 2)
    remote_dir = d / "remote-access"
    remote_dir.mkdir(parents=True, exist_ok=True)
    store = _context_store(d, context, base_url)
    xml_path = phase_scan.nmap_scan(
        _host(base_url),
        "22,445,3389,5985,5900",
        remote_dir,
    )
    phase_scan.parse_nmap(xml_path, store)


_HANDLERS: Dict[str, Handler] = {
    "web.http_surface": _web_http_surface,
    "web.tls_posture": _web_tls_posture,
    "web.auth_flow": _web_auth_flow,
    "api.schema": _api_schema,
    "api.authz": _api_authz,
    "cloud.metadata": _cloud_metadata,
    "cloud.storage": _cloud_storage,
    "infra.network_services": _infra_network_services,
    "infra.remote_access": _infra_remote_access,
}


def supported_actions() -> List[str]:
    return sorted(_HANDLERS)


def run_technique(
    action_id: str,
    target: str,
    out_dir: Any,
    base_url: str,
    context: Any = None,
) -> None:
    handler = _HANDLERS.get(str(action_id))
    if handler is None:
        raise ValueError(f"unknown technique action: {action_id}")
    handler(target, Path(out_dir), base_url, context)
