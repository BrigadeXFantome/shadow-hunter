#!/usr/bin/env python3
"""Deterministic target profile inferred from mission observations."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


PROFILE_VERSION = 1


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _host(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"//{text}"
    return (urlparse(text).hostname or "").strip(".").lower()


def _base_url(target: Any, target_port: Optional[int] = None) -> str:
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"http://{text}"
    parsed = urlparse(text)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or text
    port = int(target_port) if target_port else parsed.port
    if port and port not in (80, 443):
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value).strip()
    return [text] if text else []


def _iter_text(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _iter_text(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _iter_text(item)
    elif value is not None:
        text = str(value).strip()
        if text:
            yield text


_TECH_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("wordpress", ("wordpress", "wp-content", "wp-login", "woocommerce")),
    ("drupal", ("drupal",)),
    ("joomla", ("joomla",)),
    ("magento", ("magento",)),
    ("shopify", ("shopify",)),
    ("nginx", ("nginx",)),
    ("apache", ("apache", "httpd")),
    ("iis", ("iis", "internet information services")),
    ("caddy", ("caddy",)),
    ("tomcat", ("tomcat",)),
    ("jetty", ("jetty",)),
    ("php", ("php", "php-fpm", "phpmyadmin")),
    ("aspnet", ("asp.net", "aspnet", "asp net")),
    ("nodejs", ("node.js", "nodejs", "express")),
    ("django", ("django",)),
    ("flask", ("flask",)),
    ("rails", ("rails", "ruby on rails")),
    ("laravel", ("laravel",)),
    ("spring", ("spring", "spring boot")),
    ("react", ("react", "reactjs")),
    ("nextjs", ("next.js", "nextjs")),
    ("angular", ("angular", "angularjs")),
    ("vue", ("vue.js", "vuejs", "nuxt")),
    ("graphql", ("graphql",)),
    ("jenkins", ("jenkins",)),
    ("gitlab", ("gitlab",)),
    ("grafana", ("grafana",)),
    ("kibana", ("kibana",)),
    ("elasticsearch", ("elasticsearch",)),
    ("kubernetes", ("kubernetes", "k8s")),
    ("docker", ("docker",)),
    ("redis", ("redis",)),
    ("mongodb", ("mongodb", "mongo")),
    ("mysql", ("mysql", "mariadb")),
    ("postgresql", ("postgresql", "postgres")),
    ("mssql", ("mssql", "sql server")),
    ("oracle", ("oracle",)),
    ("cloudflare", ("cloudflare", "cf-ray", "cf-cache-status")),
    ("akamai", ("akamai",)),
    ("fastly", ("fastly", "varnish")),
    ("cloudfront", ("cloudfront",)),
    ("azure", ("azure", "azure front door")),
    ("aws", ("aws", "amazon web services", "s3")),
    ("gcp", ("google cloud", "gcp", "google frontend")),
    ("sucuri", ("sucuri",)),
    ("imperva", ("imperva", "incapsula")),
    ("f5", ("f5", "big-ip")),
)

WAF_TECHNOLOGIES = frozenset(
    {"cloudflare", "akamai", "sucuri", "imperva", "f5", "aws", "azure"}
)
CDN_TECHNOLOGIES = frozenset(
    {"cloudflare", "akamai", "fastly", "cloudfront", "azure", "gcp"}
)

_AUTH_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("login", ("login", "signin", "sign-in")),
    ("admin", ("admin", "dashboard", "console", "panel")),
    ("oauth", ("oauth", "oidc", "openid")),
    ("sso", ("sso", "saml")),
    ("jwt", ("jwt", "bearer")),
    ("session", ("session", "cookie")),
    ("api", ("/api", "graphql", "swagger", "openapi", "api-docs", "actuator")),
)


def _tokens(text: str) -> set:
    return set(re.findall(r"[a-z0-9][a-z0-9._-]*", str(text or "").lower()))


def infer_technologies(value: Any) -> set:
    tokens = _tokens(" ".join(_iter_text(value)))
    text = " ".join(_iter_text(value)).lower()
    found = set()
    for canonical, patterns in _TECH_PATTERNS:
        if any(pattern in tokens for pattern in patterns) or any(
            " " in pattern and pattern in text for pattern in patterns
        ):
            found.add(canonical)
    return found


def _header_map(value: Any) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            headers[str(key).strip().lower()] = str(item).strip()
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            text = str(item).strip()
            if ":" in text:
                key, _, raw = text.partition(":")
                headers[key.strip().lower()] = raw.strip()
            elif text:
                headers[text.lower()] = ""
    return headers


def infer_auth_surfaces(value: Any) -> set:
    text = " ".join(_iter_text(value)).lower()
    found = set()
    for label, patterns in _AUTH_PATTERNS:
        if any(pattern in text for pattern in patterns):
            found.add(label)
        elif label == "api" and re.search(r"\bapi\b", text):
            found.add(label)
    return found


@dataclass(frozen=True)
class ServiceEndpoint:
    host: str
    port: int
    protocol: str = "tcp"
    service: str = ""
    version: str = ""
    tls: bool = False
    source: str = ""

    @property
    def identity(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": int(self.port),
            "protocol": self.protocol,
            "service": self.service,
            "version": self.version,
            "tls": bool(self.tls),
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ServiceEndpoint":
        try:
            port = int(raw.get("port", 0) or 0)
        except (TypeError, ValueError):
            port = 0
        return cls(
            host=str(raw.get("host", "")),
            port=port,
            protocol=str(raw.get("protocol", "tcp") or "tcp"),
            service=str(raw.get("service", "")),
            version=str(raw.get("version", "")),
            tls=bool(raw.get("tls", False)),
            source=str(raw.get("source", "")),
        )


@dataclass
class TargetProfile:
    target: str
    host: str
    scheme: str = "http"
    port: Optional[int] = None
    base_url: str = ""
    scope: List[str] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    services: List[ServiceEndpoint] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    waf: List[str] = field(default_factory=list)
    cdn: List[str] = field(default_factory=list)
    auth_surfaces: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    live_hosts: List[str] = field(default_factory=list)
    finding_count: int = 0
    notes: List[str] = field(default_factory=list)
    updated_at: str = field(default_factory=utc_now)
    version: int = PROFILE_VERSION

    @property
    def is_web(self) -> bool:
        if self.scheme in ("http", "https"):
            return True
        if any(item.port in (80, 443, 8000, 8080, 8443, 8888) for item in self.services):
            return True
        return any(
            tech in {"nginx", "apache", "iis", "caddy", "php", "aspnet", "nodejs"}
            for tech in self.technologies
        )

    def has_technology(self, name: Any) -> bool:
        wanted = str(name or "").strip().lower()
        return bool(wanted and wanted in self.technologies)

    def has_capability(self, name: Any) -> bool:
        wanted = str(name or "").strip().lower()
        return bool(wanted and wanted in self.capabilities)

    def service_names(self) -> List[str]:
        return sorted(
            {
                item.service.lower()
                for item in self.services
                if item.service
            }
        )

    def summary(self) -> str:
        return (
            f"host={self.host or '(unknown)'} web={self.is_web} "
            f"tech={', '.join(self.technologies) or '(none)'} "
            f"services={len(self.services)} findings={self.finding_count}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": int(self.version),
            "target": self.target,
            "host": self.host,
            "scheme": self.scheme,
            "port": self.port,
            "base_url": self.base_url,
            "scope": list(self.scope),
            "excluded": list(self.excluded),
            "ports": list(self.ports),
            "services": [item.to_dict() for item in self.services],
            "technologies": list(self.technologies),
            "headers": dict(self.headers),
            "waf": list(self.waf),
            "cdn": list(self.cdn),
            "auth_surfaces": list(self.auth_surfaces),
            "capabilities": list(self.capabilities),
            "live_hosts": list(self.live_hosts),
            "finding_count": int(self.finding_count),
            "notes": list(self.notes),
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TargetProfile":
        try:
            port = int(raw["port"]) if raw.get("port") is not None else None
        except (TypeError, ValueError):
            port = None
        try:
            ports = [int(item) for item in raw.get("ports", [])]
        except (TypeError, ValueError):
            ports = []
        services = []
        for item in raw.get("services", []) or []:
            if isinstance(item, dict):
                services.append(ServiceEndpoint.from_dict(item))
        return cls(
            target=str(raw.get("target", "")),
            host=str(raw.get("host", "")),
            scheme=str(raw.get("scheme", "http") or "http"),
            port=port,
            base_url=str(raw.get("base_url", "")),
            scope=[str(item) for item in raw.get("scope", [])],
            excluded=[str(item) for item in raw.get("excluded", [])],
            ports=ports,
            services=services,
            technologies=[str(item) for item in raw.get("technologies", [])],
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            waf=[str(item) for item in raw.get("waf", [])],
            cdn=[str(item) for item in raw.get("cdn", [])],
            auth_surfaces=[str(item) for item in raw.get("auth_surfaces", [])],
            capabilities=[str(item) for item in raw.get("capabilities", [])],
            live_hosts=[str(item) for item in raw.get("live_hosts", [])],
            finding_count=int(raw.get("finding_count", 0) or 0),
            notes=[str(item) for item in raw.get("notes", [])],
            updated_at=str(raw.get("updated_at", utc_now())),
            version=int(raw.get("version", PROFILE_VERSION) or PROFILE_VERSION),
        )

    @classmethod
    def infer(
        cls,
        target: Any,
        findings: Iterable[Dict[str, Any]] = (),
        *,
        scope_context: Any = None,
        live_hosts: Iterable[Any] = (),
        headers: Optional[Dict[str, Any]] = None,
    ) -> "TargetProfile":
        text = str(target or "").strip()
        normalized_target = text
        if normalized_target and "://" not in normalized_target:
            normalized_target = f"http://{normalized_target}"
        parsed = urlparse(normalized_target)
        host = (parsed.hostname or "").strip(".").lower()
        port = parsed.port
        profile = cls(
            target=text,
            host=host,
            scheme=(parsed.scheme or "http").lower(),
            port=port,
            base_url=_base_url(text),
            ports=sorted(
                {
                    int(item)
                    for item in [port, 80, 443]
                    if item is not None and int(item) > 0
                }
            ),
        )
        if host:
            profile.scope = [host]
            profile.live_hosts = [host]

        if scope_context is not None:
            raw_scope = (
                scope_context.to_dict()
                if hasattr(scope_context, "to_dict")
                else scope_context
            )
            if isinstance(raw_scope, dict):
                profile.scope = _as_list(raw_scope.get("scope")) or profile.scope
                profile.excluded = _as_list(raw_scope.get("excluded"))
                try:
                    profile.ports = sorted(
                        {
                            int(item)
                            for item in raw_scope.get("ports", [])
                            if str(item).isdigit()
                        }
                    ) or profile.ports
                except (TypeError, ValueError):
                    pass
                if raw_scope.get("quarantined"):
                    profile.notes.append(
                        f"quarantined assets visible: {len(raw_scope['quarantined'])}"
                    )

        services: Dict[str, ServiceEndpoint] = {}
        technologies = set()
        capabilities = set()
        auth_surfaces = set()
        collected_headers: Dict[str, str] = {}
        notes = []
        finding_rows = [item for item in findings or [] if isinstance(item, dict)]
        for finding in finding_rows:
            evidence = finding.get("evidence")
            if not isinstance(evidence, dict):
                evidence = {}
            category = str(finding.get("category", "")).lower()
            name = str(finding.get("name", "")).lower()
            description = str(finding.get("description", ""))
            capability = str(finding.get("capability", "")).strip().lower()
            if capability:
                capabilities.add(capability)
            for effect in finding.get("effects", []) or []:
                if str(effect).strip():
                    capabilities.add(str(effect).strip().lower())

            try:
                finding_port = int(finding.get("port", 0) or evidence.get("port", 0) or 0)
            except (TypeError, ValueError):
                finding_port = 0
            if category in ("service", "nmap", "port") or name in (
                "open-port",
                "service",
            ):
                service_name = str(
                    evidence.get("service", evidence.get("name", name))
                ).strip()
                service_version = str(
                    evidence.get("version", evidence.get("product", ""))
                ).strip()
                protocol = str(evidence.get("protocol", "tcp") or "tcp").lower()
                if finding_port:
                    endpoint = ServiceEndpoint(
                        host=str(finding.get("host", host) or host),
                        port=finding_port,
                        protocol=protocol,
                        service=service_name,
                        version=service_version,
                        tls=finding_port in (443, 8443, 9443)
                        or "https" in description.lower(),
                        source=str(finding.get("source_action", "") or "findings"),
                    )
                    services[endpoint.identity] = endpoint

            evidence_headers = evidence.get("response_headers")
            if evidence_headers is not None:
                for key, value in _header_map(evidence_headers).items():
                    if value:
                        collected_headers[key] = value
                    else:
                        collected_headers.setdefault(key, "")

            technologies.update(
                infer_technologies(
                    [
                        evidence.get("tech"),
                        evidence.get("technologies"),
                        evidence.get("technology"),
                        evidence.get("server"),
                        evidence.get("web_server"),
                        evidence.get("framework"),
                        evidence.get("cms"),
                        evidence.get("product"),
                    ]
                )
            )
            technologies.update(
                infer_technologies(
                    [category, name, description, finding.get("remediation", "")]
                )
            )
            auth_surfaces.update(infer_auth_surfaces([category, name, description]))

        for line in live_hosts or []:
            text_line = str(line).strip()
            if not text_line:
                continue
            live_host = _host(text_line.split()[0])
            if live_host and live_host not in profile.live_hosts:
                profile.live_hosts.append(live_host)
            technologies.update(infer_technologies(text_line))

        for key, value in _header_map(headers or {}).items():
            collected_headers[key] = value
        technologies.update(infer_technologies(collected_headers))
        auth_surfaces.update(infer_auth_surfaces(collected_headers))

        if collected_headers:
            profile.headers = dict(sorted(collected_headers.items()))
        profile.services = sorted(
            services.values(),
            key=lambda item: (item.host, item.port, item.protocol),
        )
        if not profile.ports and profile.services:
            profile.ports = sorted({item.port for item in profile.services})
        profile.technologies = sorted(technologies)
        profile.capabilities = sorted(capabilities - {""})
        profile.auth_surfaces = sorted(auth_surfaces)
        profile.waf = sorted(set(profile.technologies) & WAF_TECHNOLOGIES)
        profile.cdn = sorted(set(profile.technologies) & CDN_TECHNOLOGIES)
        profile.finding_count = len(finding_rows)
        profile.live_hosts = sorted(dict.fromkeys(profile.live_hosts))
        if profile.services:
            notes.append(f"{len(profile.services)} service endpoint(s) observed")
        if profile.technologies:
            notes.append(f"{len(profile.technologies)} technology marker(s) inferred")
        if profile.capabilities:
            notes.append(f"{len(profile.capabilities)} capability/effect(s) observed")
        notes.append(
            "profile inferred deterministically from mission context and findings"
        )
        profile.notes = list(dict.fromkeys(profile.notes + notes))
        return profile

    def save(self, path: Any) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True, default=str)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(payload)
        os.replace(tmp, target)

    @classmethod
    def load(cls, path: Any) -> "TargetProfile":
        return cls.from_dict(json.loads(Path(path).read_text()))
