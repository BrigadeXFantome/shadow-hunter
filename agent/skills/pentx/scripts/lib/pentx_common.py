#!/usr/bin/env python3
"""
pentx_common.py — Shared library for all pentx phases.
Provides: findings store (JSONL v3), HTTP helpers, PoC capture, fallback scanners.
"""

import json
import os
import re
import sys
import socket
import ssl
import time
import threading
import argparse
import contextlib
import copy
import subprocess
import shlex
import shutil
from pathlib import Path
from typing import Dict, List, Any, Iterable, Optional, Sequence, Tuple, Union
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

import audit_journal
import findings_schema
import network_policy

try:
    import requests
    from bs4 import BeautifulSoup
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

# ──────────────────────────────────────────────────────────────────────
# Findings store (JSONL v2 + in-memory dedup + atomic persistence)
# ──────────────────────────────────────────────────────────────────────

PHASE_DIRECTORIES = {
    1: "phase1-recon",
    2: "phase2-scan",
    3: "phase3-vuln",
    4: "phase4-exploit",
    5: "phase5-report",
}

PHASE_CONTEXT = {
    1: (1,),
    2: (1, 2),
    3: (1, 2, 3),
    4: (1, 2, 3, 4),
    5: (1, 2, 3, 4, 5),
}


def redact_text(
    text: Any,
    extra_patterns: Optional[Any] = None,
) -> str:
    return findings_schema.redact_text(text, extra_patterns=extra_patterns)


def redact_data(
    value: Any,
    extra_patterns: Optional[Any] = None,
) -> Any:
    return findings_schema.redact_data(value, extra_patterns=extra_patterns)


def find_secret_patterns(
    text: Any,
    extra_patterns: Optional[Any] = None,
) -> List[str]:
    return findings_schema.find_secret_patterns(text, extra_patterns=extra_patterns)


def make_evidence_artifact(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    return findings_schema.make_evidence_artifact(*args, **kwargs)


create_evidence_artifact = make_evidence_artifact


def http_tool_identity() -> Tuple[str, str]:
    if REQUESTS_AVAILABLE:
        return "python-requests", str(getattr(requests, "__version__", "unknown"))
    return "python-urllib", f"{sys.version_info.major}.{sys.version_info.minor}"


EvidenceArtifactError = findings_schema.EvidenceArtifactError
SecretRedactionError = findings_schema.SecretRedactionError
EngagementModeError = findings_schema.EngagementModeError
normalize_engagement_mode = findings_schema.normalize_engagement_mode


def _stored_engagement_mode(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    try:
        return findings_schema.normalize_engagement_mode(value)
    except findings_schema.EngagementModeError:
        return None


def _context_engagement_mode(context: Any) -> Optional[str]:
    if context is None:
        return None
    getter = getattr(context, "execution_metadata", None)
    if not callable(getter):
        return None
    try:
        metadata = getter()
    except Exception:
        return None
    if not isinstance(metadata, dict):
        return None
    return _stored_engagement_mode(metadata.get("engagement_mode"))


def _apply_engagement_mode(
    finding: Dict[str, Any], mode: Optional[str]
) -> None:
    if not mode:
        return
    finding["schema_version"] = findings_schema.SCHEMA_VERSION
    finding["engagement_mode"] = mode
    _, artifact = findings_schema._locate_artifact(finding)
    if isinstance(artifact, dict):
        artifact["engagement_mode"] = mode


def _finding_engagement_modes(finding: Dict[str, Any]) -> List[str]:
    modes: List[str] = []
    root_mode = _stored_engagement_mode(finding.get("engagement_mode"))
    if root_mode is not None:
        modes.append(root_mode)
    _, artifact = findings_schema.locate_evidence_artifact(finding)
    if isinstance(artifact, dict):
        artifact_mode = _stored_engagement_mode(
            artifact.get("engagement_mode")
        )
        if artifact_mode is not None and artifact_mode not in modes:
            modes.append(artifact_mode)
    return modes


def _snapshot_host(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if "://" not in text:
        text = f"//{text}"
    parsed = urlparse(text)
    host = (parsed.hostname or "").strip().strip(".").lower()
    return host or None


def _snapshot_in_scope(finding: Dict[str, Any], target_host: Optional[str]) -> bool:
    if not target_host:
        return True
    host = _snapshot_host(finding.get("host"))
    if not host:
        return True
    return host == target_host or host.endswith(f".{target_host}")


class FindingsStore:
    def __init__(self, out_dir: Path, *, redaction_patterns: Optional[Any] = None):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.out_dir / "findings.jsonl"
        self.lock_path = self.out_dir / ".findings.jsonl.lock"
        self.evidence_dir = self.out_dir / "evidence"
        self.audit_path = (
            self.out_dir / audit_journal.EVIDENCE_AUDIT_FILENAME
        )
        self.evidence_audit_path = self.audit_path
        self.redaction_patterns = redaction_patterns
        self._evidence_defaults: Dict[str, Any] = {}
        self._by_key: Dict[str, Dict] = {}
        self._lock = threading.RLock()
        if self.audit_path.exists():
            audit_journal.verify_chain(self.audit_path)
        self._load()

    def set_evidence_context(
        self,
        context: Any = None,
        *,
        mission_id: str = "",
        action_id: str = "",
        tool: str = "",
        tool_version: Any = "",
        command: Any = None,
        target: str = "",
        auto_command_from_poc: bool = False,
        engagement_mode: Optional[str] = None,
    ) -> None:
        metadata: Dict[str, Any] = {}
        if context is not None:
            getter = getattr(context, "execution_metadata", None)
            if callable(getter):
                try:
                    raw = getter()
                except Exception:
                    raw = {}
                if isinstance(raw, dict):
                    metadata.update(raw)
        if engagement_mode is not None:
            resolved_mode = findings_schema.normalize_engagement_mode(
                engagement_mode
            )
        else:
            resolved_mode = _stored_engagement_mode(
                metadata.get("engagement_mode")
            )
        resolved = {
            "mission_id": mission_id or metadata.get("mission_id", ""),
            "action_id": action_id or metadata.get("action_id", ""),
            "tool": tool or metadata.get("tool", ""),
            "tool_version": tool_version
            if tool_version not in (None, "")
            else metadata.get("tool_version", ""),
            "command": command if command not in (None, "", []) else metadata.get("command"),
            "target": target or metadata.get("target", ""),
            "engagement_mode": resolved_mode,
            "auto_command_from_poc": bool(auto_command_from_poc),
        }
        self._evidence_defaults = {
            key: value for key, value in resolved.items() if value not in (None, "", [])
        }

    def _patterns(self, extra_patterns: Optional[Any] = None) -> Optional[Any]:
        if extra_patterns is not None:
            return extra_patterns
        return self.redaction_patterns

    def _load(self):
        if not self.path.exists():
            return
        for line in self.path.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                finding = self._prepare_finding(json.loads(line))
            except (
                findings_schema.SchemaVersionError,
                findings_schema.EngagementModeError,
                audit_journal.AuditJournalError,
            ):
                raise
            except Exception:
                continue
            key = finding.get("key")
            if not key:
                continue
            if key in self._by_key:
                self._by_key[key] = findings_schema.merge_findings(
                    self._by_key[key],
                    finding,
                    base_dir=self.out_dir,
                    extra_patterns=self.redaction_patterns,
                )
            else:
                self._by_key[key] = finding

    @contextlib.contextmanager
    def _file_lock(self):
        if fcntl is None:
            yield
            return
        handle = self.lock_path.open("a+")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()

    def _merge_on_disk(self) -> None:
        if not self.path.exists():
            return
        for line in self.path.read_text(errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                finding = self._prepare_finding(json.loads(line))
            except (
                findings_schema.SchemaVersionError,
                findings_schema.EngagementModeError,
                audit_journal.AuditJournalError,
            ):
                raise
            except Exception:
                continue
            key = finding.get("key")
            if not key:
                continue
            if key in self._by_key:
                self._by_key[key] = findings_schema.merge_findings(
                    self._by_key[key],
                    finding,
                    base_dir=self.out_dir,
                    extra_patterns=self.redaction_patterns,
                )
            else:
                self._by_key[key] = finding

    def _atomic_write(self, records: List[Dict]) -> None:
        temp_path = self.path.with_name(
            f".{self.path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        try:
            fd = os.open(
                temp_path,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                0o600,
            )
            with os.fdopen(fd, "w") as handle:
                for finding in records:
                    handle.write(json.dumps(finding, sort_keys=True, default=str) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass
            os.replace(temp_path, self.path)
        finally:
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass

    def _save(
        self,
        overrides: Optional[Dict[str, Dict[str, Any]]] = None,
        *,
        audit_event_type: str = "artifact_stored",
    ):
        with self._lock:
            previous = copy.deepcopy(self._by_key)
            try:
                with self._file_lock():
                    self._merge_on_disk()
                    for key, fields in (overrides or {}).items():
                        if key in self._by_key:
                            self._by_key[key].update(fields)
                    records = []
                    for key in sorted(self._by_key):
                        try:
                            prepared = self._prepare_finding(
                                self._by_key[key],
                                audit_event_type=audit_event_type,
                            )
                        except (
                            findings_schema.SchemaVersionError,
                            findings_schema.EngagementModeError,
                            audit_journal.AuditJournalError,
                        ):
                            raise
                        except Exception:
                            prepared = findings_schema.redact_finding(
                                self._by_key[key],
                                extra_patterns=self.redaction_patterns,
                            )
                        self._by_key[key] = prepared
                        records.append(prepared)
                    self._atomic_write(records)
            except Exception:
                self._by_key = previous
                raise

    @staticmethod
    def _artifact_metadata_equal(
        existing: Dict[str, Any], refreshed: Dict[str, Any]
    ) -> bool:
        ignored = (
            set(findings_schema._HASH_KEYS)
            | set(findings_schema._ARTIFACT_PATH_KEYS)
            | set(findings_schema._RAW_ARTIFACT_KEYS)
            | set(findings_schema._TIMESTAMP_KEYS)
        )
        existing_meta = {
            key: value for key, value in existing.items() if key not in ignored
        }
        refreshed_meta = {
            key: value for key, value in refreshed.items() if key not in ignored
        }
        return existing_meta == refreshed_meta

    def verify_evidence_audit(self) -> bool:
        return audit_journal.verify_chain(self.audit_path)

    def verify_audit_chain(self) -> bool:
        return self.verify_evidence_audit()

    def _store_artifact(
        self,
        artifact: Dict[str, Any],
        engagement_mode: Optional[str] = None,
        *,
        audit_event_type: str = "artifact_stored",
    ) -> Dict[str, Any]:
        requested_mode = findings_schema.normalize_engagement_mode(
            engagement_mode
        )
        existing_mode = None
        if isinstance(artifact, dict) and "engagement_mode" in artifact:
            raw_mode = artifact.get("engagement_mode")
            if raw_mode is None or raw_mode == "":
                artifact.pop("engagement_mode", None)
            else:
                try:
                    existing_mode = findings_schema.normalize_engagement_mode(
                        raw_mode
                    )
                except findings_schema.EngagementModeError as exc:
                    raise EngagementModeError(
                        "artifact.engagement_mode must be one of: "
                        + ", ".join(findings_schema.ENGAGEMENT_MODES)
                    ) from exc
                if existing_mode is not None:
                    artifact["engagement_mode"] = existing_mode
        if isinstance(artifact, dict):
            for key in findings_schema.FORBIDDEN_ARTIFACT_CHAIN_FIELDS:
                if key in artifact:
                    raise findings_schema.EvidenceArtifactError(
                        f"artifact.{key} is forbidden"
                    )
        if (
            requested_mode
            and existing_mode
            and requested_mode != existing_mode
        ):
            raise EngagementModeError(
                "engagement_mode conflict: artifact uses "
                f"{existing_mode}, requested {requested_mode}"
            )
        final_mode = existing_mode or requested_mode
        raw = findings_schema.artifact_raw_content(artifact)
        if raw is None:
            return artifact
        digest = findings_schema.sha256_hex(raw)
        for key in findings_schema._HASH_KEYS:
            value = artifact.get(key)
            if value in (None, ""):
                continue
            declared = findings_schema._normalize_hash(value)
            if not declared or declared != digest:
                raise findings_schema.EvidenceArtifactError(
                    "declared evidence artifact hash does not match content"
                )
        audit_journal.verify_chain(self.audit_path)
        self.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.evidence_dir, 0o700)
        except OSError:
            pass
        target = self.evidence_dir / f"{digest}.txt"
        if target.exists():
            try:
                existing = target.read_bytes()
            except OSError as exc:
                raise findings_schema.EvidenceArtifactError(
                    "stored evidence artifact cannot be read"
                ) from exc
            if findings_schema.sha256_hex(existing) != digest:
                raise findings_schema.EvidenceArtifactError(
                    "content-addressed evidence artifact integrity failure"
                )
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        else:
            temp_path = target.with_name(
                f".{target.name}.tmp.{os.getpid()}.{threading.get_ident()}"
            )
            try:
                fd = os.open(
                    temp_path,
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                    0o600,
                )
                with os.fdopen(fd, "wb") as handle:
                    handle.write(raw)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(temp_path, 0o600)
                except OSError:
                    pass
                os.replace(temp_path, target)
            finally:
                if temp_path.exists():
                    try:
                        temp_path.unlink()
                    except OSError:
                        pass
        clean = findings_schema.strip_artifact_raw(artifact)
        clean["artifact_sha256"] = f"sha256:{digest}"
        clean["sha256"] = digest
        clean["artifact_path"] = f"evidence/{digest}.txt"
        if final_mode:
            clean["engagement_mode"] = final_mode
        audit_journal.append_event(
            self.audit_path,
            audit_event_type,
            artifact_id=clean["artifact_path"],
            artifact_sha256=digest,
            engagement_mode=final_mode,
            result="ok",
        )
        return clean

    def _prepare_finding(
        self,
        finding: Dict[str, Any],
        extra_patterns: Optional[Any] = None,
        *,
        audit_event_type: str = "artifact_stored",
    ) -> Dict[str, Any]:
        patterns = self._patterns(extra_patterns)
        migrated = findings_schema.migrate_finding(
            copy.deepcopy(finding),
            base_dir=self.out_dir,
            extra_patterns=patterns,
        )
        field, artifact = findings_schema.locate_evidence_artifact(migrated)
        if field and artifact is not None and findings_schema.artifact_raw_content(artifact) is not None:
            probe = {
                key: copy.deepcopy(value)
                for key, value in artifact.items()
                if key not in ("artifact_path", "path")
            }
            if findings_schema.evidence_artifact_valid(
                probe, migrated, base_dir=self.out_dir
            ):
                migrated[field] = self._store_artifact(
                    artifact,
                    audit_event_type=audit_event_type,
                )
            else:
                migrated[field] = findings_schema.strip_artifact_raw(artifact)
            migrated = findings_schema.migrate_finding(
                migrated,
                base_dir=self.out_dir,
                extra_patterns=patterns,
            )
        return migrated

    @staticmethod
    def make_key(host: str, port: int, category: str, name: str) -> str:
        return f"{host}:{port}:{category}:{name}"

    def add(self, host: str, port: int, category: str, name: str,
            severity: str, status: str, evidence: Dict[str, Any],
            description: str = "", remediation: str = "", cvss: float = 0.0,
            references: Optional[List[str]] = None, poc_request: str = "", poc_response: str = "",
            *, risk: Any = None, confidence: Optional[float] = None,
            capability: str = "", effects: Optional[List[str]] = None,
            source_action: str = "",
            evidence_artifact: Optional[Dict[str, Any]] = None,
            artifact: Optional[Dict[str, Any]] = None,
            mission_id: str = "", action_id: str = "", mission_action_id: str = "",
            tool: str = "", tool_version: Any = "", command: Any = None,
            target: str = "", artifact_path: str = "", timestamp: Optional[str] = None,
            simulated: bool = False, placeholder: bool = False,
            business_impact: Any = None,
            redaction_patterns: Optional[Any] = None,
            engagement_mode: Optional[str] = None) -> str:
        key = self.make_key(host, port, category, name)
        patterns = self._patterns(redaction_patterns)
        defaults = self._evidence_defaults
        explicit_mode = findings_schema.normalize_engagement_mode(
            engagement_mode
        )
        context_mode = _stored_engagement_mode(
            defaults.get("engagement_mode")
        )
        mission_id = mission_id or defaults.get("mission_id", "")
        action_id = action_id or defaults.get("action_id", "")
        if not tool:
            tool = defaults.get("tool", "")
        if tool_version in (None, ""):
            tool_version = defaults.get("tool_version", "")
        if command in (None, "", []):
            command = defaults.get("command")
        if not target:
            target = defaults.get("target", "")
        inferred_capability = capability or findings_schema.infer_capability(category, name)
        status_value = status
        if simulated and status_value in (
            findings_schema.CONFIRMED,
            findings_schema.EXECUTED,
        ):
            status_value = findings_schema.SIMULATED
        if placeholder and status_value == findings_schema.CONFIRMED:
            status_value = findings_schema.SUSPECTED
        try:
            confidence_value = (
                float(confidence)
                if confidence is not None
                else float(findings_schema.CONFIDENCE_BY_STATUS.get(status_value, 0.1))
            )
        except (TypeError, ValueError):
            confidence_value = float(findings_schema.CONFIDENCE_BY_STATUS.get(status_value, 0.1))
        if hasattr(risk, "to_dict"):
            risk = risk.to_dict()
        safe_poc_request = findings_schema.redact_text(
            poc_request or "", extra_patterns=patterns
        )
        safe_poc_response = findings_schema.redact_text(
            poc_response or "", extra_patterns=patterns
        )[:50000]
        if (
            command in (None, "", [])
            and defaults.get("auto_command_from_poc")
            and safe_poc_request
        ):
            command = safe_poc_request.strip().splitlines()[0][:512]
        selected_artifact = (
            evidence_artifact if evidence_artifact is not None else artifact
        )
        resolved_mode = explicit_mode or context_mode
        if isinstance(selected_artifact, dict):
            selected_artifact = copy.deepcopy(selected_artifact)
            artifact_state, artifact_mode = (
                findings_schema._engagement_mode_state(selected_artifact)
            )
            if artifact_state == "invalid":
                raise EngagementModeError(
                    "artifact.engagement_mode must be one of: "
                    + ", ".join(findings_schema.ENGAGEMENT_MODES)
                )
            artifact_mode = artifact_mode if artifact_state == "valid" else None
            if (
                explicit_mode
                and artifact_mode
                and explicit_mode != artifact_mode
            ):
                raise EngagementModeError(
                    "engagement_mode conflict: explicit "
                    f"{explicit_mode} vs evidence artifact {artifact_mode}"
                )
            resolved_mode = explicit_mode or artifact_mode or context_mode
            if resolved_mode:
                selected_artifact["engagement_mode"] = resolved_mode
            defaults = {
                "mission_id": mission_id,
                "action_id": action_id,
                "mission_action_id": mission_action_id,
                "tool": tool,
                "tool_version": tool_version,
                "command": command,
                "target": target,
                "artifact_path": artifact_path,
                "timestamp": timestamp,
            }
            for field_name, value in defaults.items():
                if value not in (None, "") and not selected_artifact.get(field_name):
                    selected_artifact[field_name] = value
            if simulated:
                selected_artifact["simulated"] = True
            if placeholder:
                selected_artifact["placeholder"] = True
        elif (
            selected_artifact is None
            and status_value == findings_schema.CONFIRMED
            and tool
            and tool_version not in (None, "")
            and command
            and target
        ):
            raw_parts: List[str] = []
            if safe_poc_request:
                raw_parts.append(safe_poc_request)
            if safe_poc_response:
                raw_parts.append(safe_poc_response)
            if not raw_parts and evidence:
                raw_parts.append(json.dumps(evidence, sort_keys=True, default=str))
            raw_content = "\n\n".join(raw_parts)
            if raw_content:
                selected_artifact = findings_schema.make_evidence_artifact(
                    raw_content,
                    tool=tool,
                    tool_version=tool_version,
                    command=command,
                    target=target,
                    mission_id=mission_id,
                    action_id=action_id,
                    mission_action_id=mission_action_id,
                    timestamp=timestamp,
                    engagement_mode=resolved_mode,
                    extra_patterns=patterns,
                    artifact_path=artifact_path or None,
                )
                if simulated:
                    selected_artifact["simulated"] = True
                if placeholder:
                    selected_artifact["placeholder"] = True
        finding: Dict[str, Any] = {
            "schema_version": (
                findings_schema.SCHEMA_VERSION
                if resolved_mode
                else findings_schema.LEGACY_SCHEMA_VERSION
            ),
            "key": key,
            "host": host,
            "port": port,
            "category": category,
            "name": name,
            "severity": severity,
            "status": status_value,
            "confidence": confidence_value,
            "capability": inferred_capability,
            "effects": (
                [str(effect) for effect in effects]
                if isinstance(effects, (list, tuple, set))
                else findings_schema.infer_effects(inferred_capability)
            ),
            "evidence": evidence,
            "description": description,
            "remediation": remediation,
            "cvss": cvss,
            "references": references or [],
            "poc_request": safe_poc_request,
            "poc_response": safe_poc_response,
            "risk": risk if isinstance(risk, dict) else None,
            "source_action": source_action or "",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        if selected_artifact is not None:
            finding["evidence_artifact"] = selected_artifact
        if resolved_mode:
            finding["engagement_mode"] = resolved_mode
        if simulated:
            finding["simulated"] = True
        if placeholder:
            finding["placeholder"] = True
        if mission_id:
            finding["mission_id"] = mission_id
        if action_id:
            finding["action_id"] = action_id
        if business_impact is not None:
            finding["business_impact"] = copy.deepcopy(business_impact)
        existing = self._by_key.get(key)
        if resolved_mode and existing is not None:
            existing_modes = _finding_engagement_modes(existing)
            if any(mode != resolved_mode for mode in existing_modes):
                raise EngagementModeError(
                    "engagement_mode conflict for finding "
                    f"{key}: requested {resolved_mode}, found "
                    + ", ".join(existing_modes)
                )
        prepared = self._prepare_finding(finding, extra_patterns=patterns)
        with self._lock:
            if key in self._by_key:
                self._by_key[key] = findings_schema.merge_findings(
                    self._by_key[key],
                    prepared,
                    base_dir=self.out_dir,
                    extra_patterns=patterns,
                )
            else:
                self._by_key[key] = prepared
            self._save()
        return key

    def get_all(self) -> List[Dict]:
        with self._lock:
            return [copy.deepcopy(finding) for finding in self._by_key.values()]

    def get_confirmed(self) -> List[Dict]:
        return [f for f in self.get_all() if f.get("status") == "Confirmed"]

    def get_by_capability(self, capability: str) -> List[Dict]:
        return [f for f in self.get_all() if f.get("capability") == capability]

    def set_status(self, key: str, status: str):
        with self._lock:
            if key in self._by_key:
                finding = self._by_key[key]
                normalized_status, status_reason = (
                    findings_schema.normalize_status_detail(
                        status,
                        finding,
                        base_dir=self.out_dir,
                    )
                )
                confidence = float(
                    findings_schema.CONFIDENCE_BY_STATUS.get(normalized_status, 0.1)
                )
                fields: Dict[str, Any] = {
                    "status": normalized_status,
                    "confidence": confidence,
                }
                finding["status"] = normalized_status
                finding["confidence"] = confidence
                if status_reason:
                    finding["status_reason"] = status_reason
                    fields["status_reason"] = status_reason
                else:
                    finding.pop("status_reason", None)
                    fields["status_reason"] = None
                self._save({key: fields})

    @staticmethod
    def _clear_artifact_fields(finding: Dict[str, Any], fields: Dict[str, Any]) -> None:
        finding.pop("evidence_artifact", None)
        finding.pop("artifact", None)
        fields["evidence_artifact"] = None
        fields["artifact"] = None
        evidence = finding.get("evidence")
        if isinstance(evidence, dict):
            if "artifact" in evidence or findings_schema._artifact_looks_like_artifact(evidence):
                cleaned = {
                    k: v for k, v in evidence.items() if k not in ("artifact",)
                }
                finding["evidence"] = cleaned
                fields["evidence"] = cleaned

    def set_poc(
        self,
        key: str,
        req: str,
        resp: str,
        *,
        engagement_mode: Optional[str] = None,
    ):
        with self._lock:
            if key not in self._by_key:
                return
            finding = self._by_key[key]
            explicit_mode = findings_schema.normalize_engagement_mode(
                engagement_mode
            )
            artifact_field, existing_artifact = (
                findings_schema.locate_evidence_artifact(finding)
            )
            artifact_mode = (
                _stored_engagement_mode(
                    existing_artifact.get("engagement_mode")
                )
                if isinstance(existing_artifact, dict)
                else None
            )
            root_mode = _stored_engagement_mode(
                finding.get("engagement_mode")
            )
            if artifact_mode and root_mode and artifact_mode != root_mode:
                raise EngagementModeError(
                    "engagement_mode conflict: finding uses "
                    f"{root_mode}, artifact uses {artifact_mode}"
                )
            context_mode = _stored_engagement_mode(
                self._evidence_defaults.get("engagement_mode")
            )
            resolved_mode = (
                explicit_mode
                or artifact_mode
                or root_mode
                or context_mode
            )
            patterns = self._patterns()
            safe_request, request_patterns = findings_schema.redact_text_with_metadata(
                req or "", extra_patterns=patterns
            )
            safe_response, response_patterns = findings_schema.redact_text_with_metadata(
                resp or "", extra_patterns=patterns
            )
            safe_response = safe_response[:50000]
            applied_patterns = sorted(set(request_patterns + response_patterns))
            fields: Dict[str, Any] = {
                "poc_request": safe_request,
                "poc_response": safe_response,
            }
            if resolved_mode:
                if finding.get("schema_version") != findings_schema.SCHEMA_VERSION:
                    fields["schema_version"] = findings_schema.SCHEMA_VERSION
                if finding.get("engagement_mode") != resolved_mode:
                    fields["engagement_mode"] = resolved_mode
                if (
                    isinstance(existing_artifact, dict)
                    and existing_artifact.get("engagement_mode") != resolved_mode
                ):
                    updated_artifact = copy.deepcopy(existing_artifact)
                    updated_artifact["engagement_mode"] = resolved_mode
                    if artifact_field == "evidence":
                        evidence_value = finding.get("evidence")
                        if isinstance(evidence_value, dict) and isinstance(
                            evidence_value.get("artifact"), dict
                        ):
                            updated_evidence = copy.deepcopy(evidence_value)
                            updated_evidence["artifact"] = updated_artifact
                            fields["evidence"] = updated_evidence
                        else:
                            fields["evidence"] = updated_artifact
                    elif artifact_field in ("evidence_artifact", "artifact"):
                        fields[artifact_field] = updated_artifact
            if applied_patterns:
                existing = finding.get("redaction")
                existing_patterns: List[str] = []
                if isinstance(existing, dict) and isinstance(
                    existing.get("patterns"), list
                ):
                    existing_patterns = [
                        str(item) for item in existing["patterns"]
                    ]
                updated_redaction = dict(existing) if isinstance(existing, dict) else {}
                updated_redaction["patterns"] = sorted(
                    set(existing_patterns + applied_patterns)
                )
                if updated_redaction.get("applied") is not False:
                    updated_redaction["applied"] = True
                if updated_redaction != existing:
                    fields["redaction"] = updated_redaction
            if finding.get("status") == findings_schema.CONFIRMED:
                _, artifact = findings_schema.locate_evidence_artifact(finding)
                metadata = artifact if isinstance(artifact, dict) else {}
                raw_parts = [part for part in (safe_request, safe_response) if part]
                raw_content = "\n\n".join(raw_parts)
                required = (
                    metadata.get("tool"),
                    metadata.get("tool_version"),
                    metadata.get("command"),
                    metadata.get("target"),
                )
                has_identity = (
                    bool(metadata.get("mission_action_id"))
                    or bool(metadata.get("mission_id") and metadata.get("action_id"))
                    or bool(metadata.get("mission_id") and finding.get("source_action"))
                )
                if raw_content and all(value not in (None, "", []) for value in required) and has_identity:
                    raw_command = metadata.get("command")
                    if isinstance(raw_command, (list, tuple)):
                        evidence_command: Union[str, List[str]] = [
                            str(part) for part in raw_command
                        ]
                    else:
                        evidence_command = str(raw_command or "")
                    refreshed = findings_schema.make_evidence_artifact(
                        raw_content,
                        tool=metadata.get("tool", ""),
                        tool_version=metadata.get("tool_version", ""),
                        command=evidence_command,
                        target=metadata.get("target", ""),
                        mission_id=metadata.get("mission_id", ""),
                        action_id=metadata.get("action_id", ""),
                        mission_action_id=metadata.get("mission_action_id", ""),
                        timestamp=metadata.get("timestamp"),
                        engagement_mode=resolved_mode,
                        extra_patterns=patterns,
                    )
                    for flag in ("simulated", "placeholder"):
                        if metadata.get(flag) is True:
                            refreshed[flag] = True
                    existing_artifact = artifact if isinstance(artifact, dict) else {}
                    existing_valid = bool(existing_artifact) and (
                        findings_schema.evidence_artifact_valid(
                            existing_artifact, finding, base_dir=self.out_dir
                        )
                    )
                    refreshed_digest = findings_schema._normalize_hash(
                        refreshed.get("sha256")
                    )
                    existing_digest = ""
                    if existing_valid:
                        existing_digest = (
                            findings_schema._normalize_hash(
                                existing_artifact.get("sha256")
                            )
                            or findings_schema._normalize_hash(
                                existing_artifact.get("artifact_sha256")
                            )
                            or findings_schema._normalize_hash(
                                existing_artifact.get("hash")
                            )
                        )
                    content_same = bool(
                        existing_valid
                        and refreshed_digest
                        and existing_digest == refreshed_digest
                    )
                    metadata_same = content_same and self._artifact_metadata_equal(
                        existing_artifact, refreshed
                    )
                    if metadata_same:
                        if finding.get("status_reason") is not None:
                            fields["status_reason"] = None
                        if finding.get("artifact") is not None:
                            fields["artifact"] = None
                    else:
                        if content_same:
                            for timestamp_key in findings_schema._TIMESTAMP_KEYS:
                                if timestamp_key in existing_artifact:
                                    refreshed[timestamp_key] = existing_artifact[
                                        timestamp_key
                                    ]
                                else:
                                    refreshed.pop(timestamp_key, None)
                        else:
                            new_timestamp = findings_schema.utc_now()
                            for timestamp_key in findings_schema._TIMESTAMP_KEYS:
                                refreshed.pop(timestamp_key, None)
                            refreshed["timestamp"] = new_timestamp
                            refreshed["captured_at"] = new_timestamp
                        candidate = dict(finding)
                        candidate.update(fields)
                        candidate["evidence_artifact"] = refreshed
                        errors = findings_schema.validate_evidence_artifact(
                            refreshed, candidate, base_dir=self.out_dir
                        )
                        if errors:
                            fields["status"] = findings_schema.SUSPECTED
                            fields["confidence"] = float(
                                findings_schema.CONFIDENCE_BY_STATUS[
                                    findings_schema.SUSPECTED
                                ]
                            )
                            fields["status_reason"] = (
                                findings_schema.STATUS_REASON_ARTIFACT_INVALID
                            )
                            self._clear_artifact_fields(finding, fields)
                        else:
                            fields["evidence_artifact"] = refreshed
                            fields["artifact"] = None
                            fields["status_reason"] = None
                else:
                    fields["status"] = findings_schema.SUSPECTED
                    fields["confidence"] = float(
                        findings_schema.CONFIDENCE_BY_STATUS[
                            findings_schema.SUSPECTED
                        ]
                    )
                    fields["status_reason"] = (
                        findings_schema.STATUS_REASON_ARTIFACT_MISSING
                    )
                    self._clear_artifact_fields(finding, fields)
            changed = False
            for field_name, value in fields.items():
                if value is None:
                    if field_name in finding and finding.get(field_name) is not None:
                        changed = True
                        break
                elif finding.get(field_name) != value or field_name not in finding:
                    changed = True
                    break
            if not changed:
                return
            self._save({key: fields}, audit_event_type="artifact_refreshed")

    def set_risk(self, key: str, risk: Any) -> bool:
        with self._lock:
            if key not in self._by_key:
                return False
            if hasattr(risk, "to_dict"):
                risk = risk.to_dict()
            fields = {"risk": risk}
            if isinstance(risk, dict) and risk.get("action"):
                fields["source_action"] = risk["action"]
            self._by_key[key].update(fields)
            self._save({key: fields})
            return True

    def get_risk_summary(self, goal: Optional[str] = None) -> Dict[str, Any]:
        findings = self.get_all()
        assessed = [f for f in findings if isinstance(f.get("risk"), dict)]
        by_tier: Dict[str, int] = {}
        composites: List[float] = []
        for finding in assessed:
            risk = finding["risk"]
            tier = (
                risk.get("applied_tier")
                or risk.get("computed_tier")
                or risk.get("tier")
                or "Unknown"
            )
            by_tier[tier] = by_tier.get(tier, 0) + 1
            try:
                composites.append(float(risk.get("composite") or 0.0))
            except (TypeError, ValueError):
                pass
        top = sorted(
            assessed,
            key=lambda f: float(f.get("risk", {}).get("composite") or 0.0),
            reverse=True,
        )[:10]
        return {
            "goal": goal,
            "total": len(findings),
            "assessed": len(assessed),
            "confirmed": sum(1 for f in findings if f.get("status") == "Confirmed"),
            "potential": sum(1 for f in findings if f.get("status") == "Potential"),
            "by_tier": by_tier,
            "avg_composite": round(sum(composites) / len(composites), 2) if composites else 0.0,
            "max_cvss": max((float(f.get("cvss") or 0.0) for f in findings), default=0.0),
            "top_findings": [
                {
                    "key": f.get("key"),
                    "host": f.get("host"),
                    "name": f.get("name"),
                    "cvss": f.get("cvss"),
                    "composite": f.get("risk", {}).get("composite"),
                    "tier": f.get("risk", {}).get("applied_tier")
                    or f.get("risk", {}).get("computed_tier"),
                    "action": f.get("source_action")
                    or f.get("risk", {}).get("action"),
                }
                for f in top
            ],
        }

    @classmethod
    def merge_dirs(
        cls,
        dirs,
        *,
        engagement_mode: Optional[str] = None,
        context: Any = None,
    ) -> List[Dict]:
        if engagement_mode is not None:
            provided_mode = findings_schema.normalize_engagement_mode(
                engagement_mode
            )
        else:
            provided_mode = _context_engagement_mode(context)
        merged: Dict[str, Dict] = {}
        for directory in dirs:
            base = Path(directory)
            path = base / "findings.jsonl" if base.is_dir() else base
            base_dir = base if base.is_dir() else base.parent
            if not path.exists():
                continue
            for line in path.read_text(errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    finding = findings_schema.migrate_finding(
                        json.loads(line),
                        base_dir=base_dir,
                    )
                except (
                    findings_schema.SchemaVersionError,
                    findings_schema.EngagementModeError,
                ):
                    raise
                except Exception:
                    continue
                artifact_field, artifact = findings_schema.locate_evidence_artifact(finding)
                if artifact_field and isinstance(artifact, dict):
                    for path_key in ("artifact_path", "path"):
                        value = artifact.get(path_key)
                        if isinstance(value, str) and value and not Path(value).is_absolute():
                            artifact[path_key] = str((base_dir / value).resolve())
                    finding[artifact_field] = artifact
                if provided_mode:
                    existing_modes = _finding_engagement_modes(finding)
                    conflicts = [
                        mode
                        for mode in existing_modes
                        if mode != provided_mode
                    ]
                    if conflicts:
                        raise EngagementModeError(
                            "engagement_mode conflict for finding "
                            f"{finding.get('key', '')}: requested "
                            f"{provided_mode}, found "
                            + ", ".join(existing_modes)
                        )
                    _apply_engagement_mode(finding, provided_mode)
                key = finding.get("key")
                if not key:
                    continue
                if key in merged:
                    merged[key] = findings_schema.merge_findings(
                        merged[key], finding, base_dir=base_dir
                    )
                else:
                    merged[key] = finding
        return [merged[key] for key in sorted(merged)]

    def get_context_snapshot(
        self,
        target_phase: Any,
        *,
        target: Any = None,
        goal: Optional[str] = None,
        include_false_positives: bool = False,
        context_root: Any = None,
    ) -> Dict[str, Any]:
        try:
            phase = int(target_phase)
        except (TypeError, ValueError) as exc:
            raise ValueError("target_phase must be an integer phase number") from exc
        if phase not in PHASE_CONTEXT:
            raise ValueError(f"unsupported target_phase: {target_phase}")

        root = Path(context_root) if context_root is not None else self.out_dir.parent
        source_dirs = [root / PHASE_DIRECTORIES[item] for item in PHASE_CONTEXT[phase]]
        resolved = {path.resolve() for path in source_dirs}
        if self.out_dir.resolve() not in resolved:
            source_dirs.append(self.out_dir)

        target_host = _snapshot_host(target)
        excluded_false_positive = 0
        excluded_out_of_scope = 0
        selected: List[Dict[str, Any]] = []
        for finding in self.merge_dirs(source_dirs):
            if not include_false_positives and finding.get("status") == "FalsePositive":
                excluded_false_positive += 1
                continue
            if not _snapshot_in_scope(finding, target_host):
                excluded_out_of_scope += 1
                continue
            selected.append(finding)

        cvss_values = []
        severity_counts: Dict[str, int] = {}
        capability_counts: Dict[str, int] = {}
        for finding in selected:
            try:
                cvss = float(finding.get("cvss") or 0.0)
            except (TypeError, ValueError):
                cvss = 0.0
            if cvss > 0.0:
                cvss_values.append(cvss)
            severity = str(finding.get("severity") or "Unknown")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            capability = str(finding.get("capability") or "unknown")
            capability_counts[capability] = capability_counts.get(capability, 0) + 1

        max_cvss = max(cvss_values, default=0.0)
        return {
            "target_phase": phase,
            "target": str(target or ""),
            "goal": str(goal or ""),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source_dirs": [str(path) for path in source_dirs],
            "findings": selected,
            "total": len(selected),
            "confirmed": sum(1 for finding in selected if finding.get("status") == "Confirmed"),
            "potential": sum(1 for finding in selected if finding.get("status") == "Potential"),
            "max_cvss": round(max_cvss, 4),
            "v_aggregated": round(max_cvss, 4),
            "by_severity": severity_counts,
            "by_capability": capability_counts,
            "excluded": {
                "false_positive": excluded_false_positive,
                "out_of_scope": excluded_out_of_scope,
            },
        }

    def import_findings(self, findings: Iterable[Dict[str, Any]]) -> int:
        imported = 0
        with self._lock:
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                try:
                    normalized = self._prepare_finding(dict(finding))
                except audit_journal.AuditJournalError:
                    raise
                except Exception:
                    continue
                key = normalized.get("key")
                if not key:
                    continue
                existing = self._by_key.get(key)
                if existing is None:
                    self._by_key[key] = normalized
                else:
                    self._by_key[key] = findings_schema.merge_findings(
                        existing,
                        normalized,
                        base_dir=self.out_dir,
                    )
                imported += 1
            if imported:
                self._save()
        return imported

    def validate(self) -> List[str]:
        errors: List[str] = []
        with self._lock:
            for key, finding in self._by_key.items():
                for error in findings_schema.validate_finding(
                    finding, base_dir=self.out_dir
                ):
                    errors.append(f"{key}: {error}")
        return errors


# ──────────────────────────────────────────────────────────────────────
# Evidence inventory and explicit, audited prune
# ──────────────────────────────────────────────────────────────────────

_EVIDENCE_FILENAME_RE = re.compile(r"^([0-9a-f]{64})\.txt$")


class EvidencePruneError(ValueError):
    """Raised when an evidence inventory or prune operation fails closed."""


def _normalize_artifact_sha256(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    if re.fullmatch(r"[0-9a-f]{64}", text):
        return text
    return ""


def _resolve_artifact_reference(store_dir: Path, raw_path: Any) -> Optional[Path]:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = store_dir / candidate
    try:
        return candidate.resolve(strict=False)
    except OSError:
        return candidate.absolute()


def _finding_evidence_references(
    finding: Dict[str, Any], store_dir: Path
) -> Tuple[List[Path], List[str]]:
    paths: List[Path] = []
    hashes: List[str] = []
    _field, artifact = findings_schema.locate_evidence_artifact(finding)
    if isinstance(artifact, dict):
        for key in findings_schema._ARTIFACT_PATH_KEYS:
            resolved = _resolve_artifact_reference(store_dir, artifact.get(key))
            if resolved is not None:
                paths.append(resolved)
        for key in findings_schema._HASH_KEYS:
            digest = _normalize_artifact_sha256(artifact.get(key))
            if digest:
                hashes.append(digest)
    return paths, hashes


def _evidence_store_directories(out_dir: Path) -> List[Tuple[Path, str]]:
    if out_dir.is_symlink() or not out_dir.is_dir():
        raise EvidencePruneError("workspace output directory is not a directory")
    result: List[Tuple[Path, str]] = [(out_dir, ".")]
    try:
        children = sorted(out_dir.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise EvidencePruneError("workspace output directory is unreadable") from exc
    phase_names = set(PHASE_DIRECTORIES.values())
    for child in children:
        if child.is_symlink() or not child.is_dir():
            continue
        if (
            child.name in phase_names
            or (child / "findings.jsonl").is_file()
            or (child / "evidence").is_dir()
        ):
            result.append((child, child.name))
    return result


def _load_findings_records(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    if path.is_symlink() or not path.is_file():
        raise EvidencePruneError(
            f"findings path is not a regular file: {path.name}"
        )
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise EvidencePruneError(
            f"findings file is unreadable: {path.name}"
        ) from exc
    records: List[Dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EvidencePruneError(
                f"findings file has malformed JSON at line {line_number}"
            ) from exc
        if not isinstance(payload, dict):
            raise EvidencePruneError(
                f"findings file has a non-object record at line {line_number}"
            )
        records.append(payload)
    return records


def _inventory_store(
    out_dir: Path, store_dir: Path, store_rel: str
) -> Dict[str, Any]:
    findings_path = store_dir / "findings.jsonl"
    evidence_dir = store_dir / "evidence"
    records = _load_findings_records(findings_path)
    artifacts: List[Dict[str, Any]] = []
    if evidence_dir.exists():
        if evidence_dir.is_symlink() or not evidence_dir.is_dir():
            raise EvidencePruneError(
                f"evidence path is not a directory: {evidence_dir.name}"
            )
        try:
            entries = sorted(evidence_dir.iterdir(), key=lambda item: item.name)
        except OSError as exc:
            raise EvidencePruneError("evidence directory is unreadable") from exc
        for entry in entries:
            if entry.name.startswith("."):
                continue
            if entry.is_symlink():
                raise EvidencePruneError(
                    f"evidence artifact must not be a symlink: {entry.name}"
                )
            if not entry.is_file():
                continue
            try:
                data = entry.read_bytes()
            except OSError as exc:
                raise EvidencePruneError(
                    f"evidence artifact is unreadable: {entry.name}"
                ) from exc
            actual = findings_schema.sha256_hex(data)
            filename_match = _EVIDENCE_FILENAME_RE.fullmatch(entry.name)
            expected = filename_match.group(1) if filename_match else ""
            managed = bool(expected)
            valid = managed and bool(data) and actual == expected
            if managed:
                status = "orphan" if valid else "invalid"
            else:
                status = "unmanaged"
            artifact_rel = (
                f"evidence/{entry.name}"
                if store_rel == "."
                else f"{store_rel}/evidence/{entry.name}"
            )
            artifacts.append(
                {
                    "store": store_rel,
                    "artifact": artifact_rel,
                    "name": entry.name,
                    "sha256": f"sha256:{actual}" if actual else "",
                    "expected_sha256": f"sha256:{expected}" if expected else "",
                    "bytes": len(data),
                    "verified": valid,
                    "managed": managed,
                    "referenced": False,
                    "referenced_by": [],
                    "status": status,
                    "_path": entry,
                    "_records": [],
                }
            )
    return {
        "dir": store_dir,
        "rel": store_rel,
        "findings_path": findings_path,
        "records": records,
        "artifacts": artifacts,
    }


def _collect_evidence_inventory(
    out_dir: Path,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    out_path = Path(out_dir)
    stores_internal: List[Dict[str, Any]] = []
    public_stores: List[Dict[str, Any]] = []
    all_artifacts: List[Dict[str, Any]] = []
    for store_dir, store_rel in _evidence_store_directories(out_path):
        internal = _inventory_store(out_path, store_dir, store_rel)
        stores_internal.append(internal)
        public_stores.append(
            {
                "store": store_rel,
                "findings": (
                    "findings.jsonl"
                    if store_rel == "."
                    else f"{store_rel}/findings.jsonl"
                ),
                "findings_count": len(internal["records"]),
                "evidence": (
                    "evidence" if store_rel == "." else f"{store_rel}/evidence"
                ),
            }
        )
        all_artifacts.extend(internal["artifacts"])

    by_path: Dict[Path, Dict[str, Any]] = {}
    by_store_hash: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for artifact in all_artifacts:
        path = artifact["_path"]
        try:
            canonical = path.resolve(strict=False)
        except OSError:
            canonical = path.absolute()
        artifact["_resolved"] = canonical
        by_path[canonical] = artifact
        expected = artifact["expected_sha256"]
        if expected:
            by_store_hash[
                (artifact["store"], expected.split(":", 1)[1])
            ] = artifact

    for store_index, store in enumerate(stores_internal):
        for record_index, record in enumerate(store["records"]):
            refs_path, refs_hash = _finding_evidence_references(
                record, store["dir"]
            )
            matched: set[int] = set()
            for ref_path in refs_path:
                matched_artifact = by_path.get(ref_path)
                if matched_artifact is not None:
                    matched.add(id(matched_artifact))
            for digest in refs_hash:
                matched_artifact = by_store_hash.get((store["rel"], digest))
                if matched_artifact is not None:
                    matched.add(id(matched_artifact))
            if not matched:
                continue
            label = str(record.get("key", "") or f"line:{record_index + 1}")
            for artifact in all_artifacts:
                if id(artifact) not in matched:
                    continue
                artifact["referenced"] = True
                if label not in artifact["referenced_by"]:
                    artifact["referenced_by"].append(label)
                artifact["_records"].append(
                    (store_index, record_index, label)
                )

    public_artifacts: List[Dict[str, Any]] = []
    for artifact in all_artifacts:
        if artifact["managed"] and artifact["verified"]:
            status = "referenced" if artifact["referenced"] else "orphan"
        elif artifact["managed"]:
            status = "invalid"
        else:
            status = "unmanaged"
        artifact["status"] = status
        artifact["referenced_by"] = sorted(artifact["referenced_by"])
        public_artifacts.append(
            {
                key: value
                for key, value in artifact.items()
                if not key.startswith("_")
            }
        )
    public_artifacts.sort(key=lambda item: (item["store"], item["name"]))
    summary = {
        "stores": len(public_stores),
        "findings": sum(store["findings_count"] for store in public_stores),
        "artifacts": len(public_artifacts),
        "referenced": sum(
            1 for item in public_artifacts if item["status"] == "referenced"
        ),
        "orphans": sum(
            1 for item in public_artifacts if item["status"] == "orphan"
        ),
        "verified": sum(
            1 for item in public_artifacts if item["verified"]
        ),
        "invalid": sum(
            1 for item in public_artifacts if item["status"] == "invalid"
        ),
        "unmanaged": sum(
            1 for item in public_artifacts if item["status"] == "unmanaged"
        ),
    }
    inventory = {
        "schema_version": "1.0",
        "stores": public_stores,
        "artifacts": public_artifacts,
        "summary": summary,
    }
    return inventory, stores_internal, all_artifacts


def inventory_evidence(out_dir: Any) -> Dict[str, Any]:
    """Return a deterministic, read-only evidence inventory."""
    inventory, _stores, _artifacts = _collect_evidence_inventory(Path(out_dir))
    return inventory


def _fsync_directory(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _acquire_findings_lock(store_dir: Path):
    lock_path = store_dir / ".findings.jsonl.lock"
    if fcntl is None:
        return None
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except Exception:
            os.close(fd)
            raise
        return fd
    except OSError as exc:
        raise EvidencePruneError(
            "findings store lock cannot be acquired"
        ) from exc


def _rewrite_findings_store(
    store_dir: Path, records: List[Dict[str, Any]]
) -> None:
    fd = _acquire_findings_lock(store_dir)
    temp_path: Optional[Path] = None
    try:
        target = store_dir / "findings.jsonl"
        temp_path = store_dir / (
            f".{target.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        out_fd = os.open(
            temp_path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        try:
            with os.fdopen(out_fd, "w", encoding="utf-8") as handle:
                for record in records:
                    handle.write(
                        json.dumps(
                            record, sort_keys=True, separators=(",", ":"), default=str
                        )
                        + "\n"
                    )
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, target)
            temp_path = None
            _fsync_directory(store_dir)
        except Exception:
            try:
                os.close(out_fd)
            except OSError:
                pass
            raise
    except EvidencePruneError:
        raise
    except OSError as exc:
        raise EvidencePruneError(
            "findings store cannot be rewritten atomically"
        ) from exc
    finally:
        if temp_path is not None and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)


def _public_artifact_row(artifact: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "store": artifact["store"],
        "artifact": artifact["artifact"],
        "sha256": artifact["sha256"],
        "referenced": artifact["referenced"],
        "referenced_by": list(artifact["referenced_by"]),
    }


def prune_evidence(
    out_dir: Any,
    *,
    mission_dir: Any = None,
    confirm: bool = False,
    include_referenced: bool = False,
    actor: str = "operator",
    now: Optional[Any] = None,
) -> Dict[str, Any]:
    """Explicitly prune verified orphan evidence and expired proposals."""
    if confirm is not True:
        raise EvidencePruneError("explicit --confirm is required")
    out_path = Path(out_dir)
    mission_path = (
        Path(mission_dir) if mission_dir is not None else out_path / "mission"
    )
    audit_path = out_path / audit_journal.EVIDENCE_AUDIT_FILENAME
    audit_journal.verify_chain(audit_path)
    inventory, stores, artifacts = _collect_evidence_inventory(out_path)
    invalid = [
        artifact for artifact in artifacts if artifact["status"] == "invalid"
    ]
    if invalid:
        names = ", ".join(item["artifact"] for item in invalid)
        raise EvidencePruneError(
            f"evidence artifact checksum verification failed: {names}"
        )
    import autonomy_mode

    proposals = autonomy_mode.find_expired_unconsumed_proposals(
        mission_path, now=now
    )
    orphan_artifacts = [
        artifact for artifact in artifacts if artifact["status"] == "orphan"
    ]
    referenced_artifacts = [
        artifact for artifact in artifacts if artifact["status"] == "referenced"
    ]
    candidates = list(orphan_artifacts)
    skipped_referenced = list(referenced_artifacts)
    if include_referenced:
        candidates.extend(referenced_artifacts)
        skipped_referenced = []
    candidates.sort(key=lambda item: (item["store"], item["name"]))
    skipped_referenced.sort(key=lambda item: (item["store"], item["name"]))

    downgraded_by_record: Dict[Tuple[int, int], Dict[str, Any]] = {}
    if include_referenced:
        for artifact in candidates:
            if not artifact["referenced"]:
                continue
            for store_index, record_index, label in artifact["_records"]:
                record = stores[store_index]["records"][record_index]
                if record.get("status") != findings_schema.CONFIRMED:
                    continue
                record["status"] = findings_schema.SUSPECTED
                findings_schema._downgrade_confidence(
                    record, findings_schema.SUSPECTED
                )
                row = {
                    "store": stores[store_index]["rel"],
                    "key": label,
                    "from": findings_schema.CONFIRMED,
                    "to": findings_schema.SUSPECTED,
                }
                downgraded_by_record[(store_index, record_index)] = row

    downgraded = sorted(
        downgraded_by_record.values(),
        key=lambda item: (item["store"], item["key"]),
    )
    sorted_proposals = sorted(
        proposals, key=lambda item: item["filename"]
    )
    if not candidates and not sorted_proposals:
        result = dict(inventory)
        result.update(
            {
                "expired_proposals": [],
                "removed": [],
                "removed_proposals": [],
                "downgraded": [],
                "skipped_referenced": [
                    _public_artifact_row(item) for item in skipped_referenced
                ],
                "operation": {
                    "performed": False,
                    "confirm": True,
                    "include_referenced": bool(include_referenced),
                    "audit_intent_seq": None,
                    "audit_result_seq": None,
                    "evidence_audit_intent_seq": None,
                    "evidence_audit_result_seq": None,
                    "evidence_audit_intent_seqs": [],
                    "evidence_audit_result_seqs": [],
                    "errors": [],
                },
            }
        )
        return result

    from storage_retention import RetentionAuditLedger

    mission_id = ""
    state_path = mission_path / "state.json"
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(state, dict):
            mission_id = str(state.get("mission_id", "") or "")
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        mission_id = ""
    ledger = RetentionAuditLedger(
        mission_path / "retention.jsonl", mission_id=mission_id
    )
    candidate_rows = [
        {
            **_public_artifact_row(item),
            "bytes": item["bytes"],
        }
        for item in candidates
    ]

    def _artifact_audit_fields(item: Dict[str, Any]) -> Dict[str, Any]:
        modes = set()
        for store_index, record_index, _label in item["_records"]:
            record = stores[store_index]["records"][record_index]
            modes.update(_finding_engagement_modes(record))
        return {
            "artifact_id": item["artifact"],
            "artifact_sha256": item["sha256"],
            "engagement_mode": next(iter(modes)) if len(modes) == 1 else None,
        }

    audit_intent_seqs: List[Optional[int]] = []
    for item in candidates:
        event = audit_journal.append_event(
            audit_path,
            "artifact_prune_intent",
            **_artifact_audit_fields(item),
            result="intent",
        )
        audit_intent_seqs.append(event.get("seq"))
    for proposal in sorted_proposals:
        event = audit_journal.append_event(
            audit_path,
            "proposal_prune_intent",
            artifact_id=proposal["filename"],
            details={
                "proposal_hash": proposal["proposal_hash"],
                "expires_at": proposal["expires_at"],
            },
            result="intent",
        )
        audit_intent_seqs.append(event.get("seq"))

    intent_details = {
        "command": "prune",
        "include_referenced": bool(include_referenced),
        "artifacts": candidate_rows,
        "proposals": [
            {
                "proposal_hash": item["proposal_hash"],
                "filename": item["filename"],
                "expires_at": item["expires_at"],
            }
            for item in sorted_proposals
        ],
        "downgrades": downgraded,
    }
    intent_record = ledger.append(
        "evidence_prune_intent", intent_details, actor=actor
    )

    stores_to_rewrite = sorted(
        {store_index for store_index, _ in downgraded_by_record},
        key=lambda index: stores[index]["rel"],
    )
    for store_index in stores_to_rewrite:
        store = stores[store_index]
        _rewrite_findings_store(store["dir"], store["records"])

    errors: List[str] = []
    deleted_artifacts: List[Dict[str, Any]] = []
    for index, artifact in enumerate(candidates):
        path = artifact["_path"]
        try:
            if path.is_symlink() or not path.is_file():
                raise OSError("artifact is no longer a regular file")
            path.unlink()
            deleted_artifacts.append(candidate_rows[index])
        except OSError as exc:
            errors.append(f"{artifact['artifact']}: {exc}")

    deleted_proposals: List[Dict[str, Any]] = []
    for proposal in sorted_proposals:
        path = mission_path / autonomy_mode.MODE_PROPOSALS_DIRNAME / proposal["filename"]
        try:
            if path.is_symlink() or not path.is_file():
                raise OSError("proposal is no longer a regular file")
            path.unlink()
            deleted_proposals.append(
                {
                    "proposal_hash": proposal["proposal_hash"],
                    "filename": proposal["filename"],
                    "expires_at": proposal["expires_at"],
                }
            )
        except OSError as exc:
            errors.append(f"{proposal['filename']}: {exc}")

    deleted_artifact_names = {
        row["artifact"] for row in deleted_artifacts
    }
    audit_result_seqs: List[Optional[int]] = []
    for item in candidates:
        outcome = (
            "deleted"
            if item["artifact"] in deleted_artifact_names
            else "error"
        )
        event = audit_journal.append_event(
            audit_path,
            "artifact_pruned",
            **_artifact_audit_fields(item),
            result=outcome,
        )
        audit_result_seqs.append(event.get("seq"))
    deleted_proposal_names = {
        row["filename"] for row in deleted_proposals
    }
    for proposal in sorted_proposals:
        outcome = (
            "deleted"
            if proposal["filename"] in deleted_proposal_names
            else "error"
        )
        event = audit_journal.append_event(
            audit_path,
            "proposal_pruned",
            artifact_id=proposal["filename"],
            details={
                "proposal_hash": proposal["proposal_hash"],
                "expires_at": proposal["expires_at"],
            },
            result=outcome,
        )
        audit_result_seqs.append(event.get("seq"))

    result_details = {
        "command": "prune",
        "include_referenced": bool(include_referenced),
        "artifacts": deleted_artifacts,
        "proposals": deleted_proposals,
        "downgrades": downgraded,
        "skipped_referenced": [
            _public_artifact_row(item) for item in skipped_referenced
        ],
        "errors": errors,
    }
    result_record = ledger.append(
        "evidence_prune_result", result_details, actor=actor
    )
    result = dict(inventory)
    result.update(
        {
            "expired_proposals": sorted_proposals,
            "removed": deleted_artifacts,
            "removed_proposals": deleted_proposals,
            "downgraded": downgraded,
            "skipped_referenced": [
                _public_artifact_row(item) for item in skipped_referenced
            ],
            "operation": {
                "performed": True,
                "confirm": True,
                "include_referenced": bool(include_referenced),
                "audit_intent_seq": intent_record.get("seq"),
                "audit_result_seq": result_record.get("seq"),
                "evidence_audit_intent_seq": (
                    audit_intent_seqs[0] if audit_intent_seqs else None
                ),
                "evidence_audit_result_seq": (
                    audit_result_seqs[0] if audit_result_seqs else None
                ),
                "evidence_audit_intent_seqs": audit_intent_seqs,
                "evidence_audit_result_seqs": audit_result_seqs,
                "errors": errors,
            },
        }
    )
    if errors:
        raise EvidencePruneError("prune completed with errors: " + "; ".join(errors))
    return result


# ──────────────────────────────────────────────────────────────────────
# HTTP helpers — always capture raw request/response for PoC
# ──────────────────────────────────────────────────────────────────────

_HTTP_OBSERVERS: List[Any] = []
_HTTP_OBSERVER_LOCK = threading.Lock()
_HTTP_PROFILE: Optional[Dict[str, Any]] = None
_HTTP_PACE_LOCK = threading.Lock()
_HTTP_LAST_REQUEST = 0.0


class HttpObservationRecorder:
    """Collect lightweight response signals for adaptive execution."""

    def __init__(self) -> None:
        self.rows: List[Dict[str, Any]] = []

    def __enter__(self) -> "HttpObservationRecorder":
        with _HTTP_OBSERVER_LOCK:
            _HTTP_OBSERVERS.append(self)
        return self

    def __exit__(self, *exc: Any) -> None:
        with _HTTP_OBSERVER_LOCK:
            if self in _HTTP_OBSERVERS:
                _HTTP_OBSERVERS.remove(self)

    def record(self, row: Dict[str, Any]) -> None:
        if len(self.rows) < 1000:
            self.rows.append(row)


def http_observation_recorder() -> HttpObservationRecorder:
    return HttpObservationRecorder()


def set_http_profile(profile: Any) -> None:
    global _HTTP_PROFILE, _HTTP_LAST_REQUEST
    if profile is None:
        _HTTP_PROFILE = None
        with _HTTP_PACE_LOCK:
            _HTTP_LAST_REQUEST = 0.0
        return
    _HTTP_PROFILE = {
        "rate_limit": float(getattr(profile, "rate_limit", 0.0) or 0.0),
        "timeout": int(getattr(profile, "timeout", 15) or 15),
    }


def clear_http_profile() -> None:
    global _HTTP_PROFILE, _HTTP_LAST_REQUEST
    _HTTP_PROFILE = None
    with _HTTP_PACE_LOCK:
        _HTTP_LAST_REQUEST = 0.0


def _http_pace() -> None:
    global _HTTP_LAST_REQUEST
    profile = _HTTP_PROFILE
    if not profile:
        return
    rate = float(profile.get("rate_limit", 0.0) or 0.0)
    if rate <= 0:
        return
    interval = 1.0 / rate
    with _HTTP_PACE_LOCK:
        now = time.monotonic()
        wait = max(0.0, _HTTP_LAST_REQUEST + interval - now)
        _HTTP_LAST_REQUEST = max(now, _HTTP_LAST_REQUEST + interval)
    if wait > 0:
        time.sleep(wait)


def _record_http_observation(
    *,
    method: str,
    url: str,
    status: int,
    headers: Any = None,
    latency_ms: Optional[float] = None,
    error: Optional[str] = None,
) -> None:
    row = {
        "method": method,
        "url": url,
        "status": int(status or 0),
        "headers": dict(headers or {}),
        "latency_ms": latency_ms,
        "error": error,
    }
    with _HTTP_OBSERVER_LOCK:
        observers = list(_HTTP_OBSERVERS)
    for observer in observers:
        observer.record(row)


def _active_proxy_url(environ: Optional[Dict[str, str]] = None) -> str:
    source = os.environ if environ is None else environ
    return str(
        source.get("PENTX_NETWORK_PROXY")
        or source.get("HTTPS_PROXY")
        or source.get("https_proxy")
        or source.get("HTTP_PROXY")
        or source.get("http_proxy")
        or ""
    ).strip()


def _proxy_address(proxy_url: str) -> Tuple[str, int, str]:
    parsed = urlparse(proxy_url)
    if parsed.scheme.lower() != "http" or not parsed.hostname:
        raise ValueError("traffic proxy URL must be http://host:port")
    return parsed.hostname, int(parsed.port or 80), parsed.scheme.lower()


def _recv_http_headers(sock: socket.socket, limit: int = 65536) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("proxy closed before sending response headers")
        data += chunk
        if len(data) > limit:
            raise ConnectionError("proxy response headers are too large")
    return data


DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; Pentx/1.0; +https://pentx.local)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Connection": "close",
}

_HTTP_STATUS_LINE = re.compile(r"^HTTP/\d+(?:\.\d+)?\s+(\d{3})(?:\s|$)")


def _build_raw_http_request(
    method: str,
    url: str,
    headers: Optional[Dict],
    data: Optional[str],
) -> Tuple[str, Any, Dict[str, str]]:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    hdrs = DEFAULT_HEADERS.copy()
    if headers:
        hdrs.update(headers)
    req_lines = [f"{method} {path} HTTP/1.1", f"Host: {parsed.netloc}"]
    for k, v in hdrs.items():
        req_lines.append(f"{k}: {v}")
    if data:
        req_lines.append(f"Content-Length: {len(data)}")
    raw_req = "\r\n".join(req_lines) + "\r\n\r\n"
    if data:
        raw_req += data
    return raw_req, parsed, hdrs


def _parse_http_status(response: str) -> int:
    first_line = response.splitlines()[0] if response else ""
    match = _HTTP_STATUS_LINE.match(first_line.strip())
    if not match:
        return 0
    return int(match.group(1))


def proxy_active() -> bool:
    return bool(_active_proxy_url())


def open_tcp_connection(
    host: str, port: int, timeout: float = 10.0
) -> socket.socket:
    """Open a TCP stream, tunneling through CONNECT when a proxy is active."""
    proxy_url = _active_proxy_url()
    if not proxy_url:
        return socket.create_connection((host, int(port)), timeout=timeout)
    proxy_host, proxy_port, _ = _proxy_address(proxy_url)
    sock = socket.create_connection(
        (proxy_host, proxy_port), timeout=timeout
    )
    sock.settimeout(timeout)
    target_host = str(host)
    if ":" in target_host and not target_host.startswith("["):
        target_host = f"[{target_host}]"
    authority = f"{target_host}:{int(port)}"
    request = (
        f"CONNECT {authority} HTTP/1.1\r\n"
        f"Host: {authority}\r\n"
        "Proxy-Connection: keep-alive\r\n\r\n"
    )
    try:
        sock.sendall(request.encode())
        head = _recv_http_headers(sock)
        if _parse_http_status(head.decode(errors="replace")) != 200:
            raise ConnectionError(
                f"traffic proxy denied CONNECT to {authority}"
            )
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def http_request(method: str, url: str, headers: Optional[Dict] = None,
                 data: Optional[str] = None, timeout: int = 15,
                 allow_redirects: bool = True) -> Tuple[str, str, int]:
    """
    Returns (raw_request, raw_response, status_code).
    Uses python-requests if available, else falls back to raw socket (basic).
    TLS certificates are always verified; add a private CA to the trust store
    for targets that use self-signed certificates.
    """
    if not REQUESTS_AVAILABLE:
        return _http_raw(method, url, headers, data, timeout)

    raw_req, _parsed, hdrs = _build_raw_http_request(
        method, url, headers, data
    )
    try:
        network_policy.check_url(url)
    except network_policy.NetworkPolicyError as exc:
        _record_http_observation(
            method=method,
            url=url,
            status=0,
            latency_ms=0.0,
            error=str(exc),
        )
        return raw_req, f"ERROR: {exc}", 0

    effective_timeout = timeout
    if _HTTP_PROFILE:
        effective_timeout = min(int(timeout), int(_HTTP_PROFILE.get("timeout", timeout)))
    started = time.monotonic()
    proxy_url = _active_proxy_url()
    proxy_kwargs: Dict[str, Any] = {}
    if proxy_url:
        proxy_kwargs = {
            "proxies": {"http": proxy_url, "https": proxy_url},
        }
    session = requests.session()
    if not hasattr(session, "trust_env"):
        session.__dict__["trust_env"] = False
    else:
        session.trust_env = False
    try:
        _http_pace()
        resp = session.request(
            method, url, headers=hdrs, data=data,
            timeout=effective_timeout, verify=True,
            allow_redirects=allow_redirects, **proxy_kwargs,
        )
        latency_ms = (time.monotonic() - started) * 1000.0
        raw_resp = f"HTTP/1.1 {resp.status_code} {resp.reason}\r\n"
        for k, v in resp.headers.items():
            raw_resp += f"{k}: {v}\r\n"
        raw_resp += "\r\n" + resp.text
        _record_http_observation(
            method=method,
            url=url,
            status=resp.status_code,
            headers=resp.headers,
            latency_ms=latency_ms,
        )
        return raw_req, raw_resp, resp.status_code
    except requests.exceptions.RequestException as e:
        _record_http_observation(
            method=method,
            url=url,
            status=0,
            latency_ms=(time.monotonic() - started) * 1000.0,
            error=str(e),
        )
        return raw_req, f"ERROR: {e}", 0


def _http_raw(method: str, url: str, headers: Optional[Dict], data: Optional[str],
              timeout: int) -> Tuple[str, str, int]:
    """Minimal raw socket HTTP for when requests is unavailable."""
    raw_req, parsed, hdrs = _build_raw_http_request(method, url, headers, data)
    try:
        network_policy.check_url(url)
    except network_policy.NetworkPolicyError as exc:
        return raw_req, f"ERROR: {exc}", 0
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    proxy_url = _active_proxy_url()

    sock: Optional[socket.socket] = None
    try:
        if proxy_url and parsed.scheme != "https":
            proxy_host, proxy_port, _ = _proxy_address(proxy_url)
            sock = socket.create_connection(
                (proxy_host, proxy_port), timeout=timeout
            )
            sock.settimeout(timeout)
            _first_line, _, rest = raw_req.partition("\r\n")
            wire_request = f"{method} {url} HTTP/1.1\r\n{rest}"
            sock.sendall(wire_request.encode())
        else:
            sock = open_tcp_connection(host, port, timeout=timeout)
            if parsed.scheme == "https":
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(raw_req.encode())
        resp = b""
        sock.settimeout(timeout)
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            resp += chunk
        text = resp.decode(errors="replace")
        return raw_req, text, _parse_http_status(text)
    except Exception as e:
        return raw_req, f"ERROR: {e}", 0
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ──────────────────────────────────────────────────────────────────────
# Fallback: TCP Port Scanner (accurate, slow)
# ──────────────────────────────────────────────────────────────────────

def port_scan(host: str, ports: List[int], timeout: float = 2.0,
              threads: int = 100) -> List[Tuple[int, str]]:
    """
    Returns list of (port, banner) for open ports.
    Accurate but single-threaded socket connect per port (threaded).
    """
    results = []
    lock = threading.Lock()

    def scan(p):
        try:
            sock = open_tcp_connection(host, p, timeout=timeout)
            banner = ""
            try:
                sock.send(b"\r\n")
                sock.settimeout(1.0)
                banner = sock.recv(1024).decode(errors="replace").strip()
            except Exception:
                pass
            sock.close()
            with lock:
                results.append((p, banner))
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(scan, ports))
    return sorted(results)


# ──────────────────────────────────────────────────────────────────────
# Fallback: Directory/File Brute (accurate, slow)
# ──────────────────────────────────────────────────────────────────────

DEFAULT_WORDLIST = [
    "admin", "login", "dashboard", "api", "config", "backup", "test", "dev",
    "staging", "phpmyadmin", "wp-admin", "wp-login.php", "xmlrpc.php",
    ".git", ".env", "config.php", "settings.py", "web.config", "server-status",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
    "actuator", "health", "metrics", "swagger", "api-docs", "graphql"
]

def dir_brute(base_url: str, wordlist: Optional[List[str]] = None, threads: int = 30,
              timeout: int = 10, recursive: bool = False) -> List[Dict]:
    """
    Returns list of dicts: {url, status, length, title}.
    """
    if not REQUESTS_AVAILABLE:
        return []

    wl = wordlist or DEFAULT_WORDLIST
    results = []
    lock = threading.Lock()

    def check(path):
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            req, resp, code = http_request("GET", url, timeout=timeout)
            length = len(resp)
            title = ""
            if code < 400 and "text/html" in resp.lower()[:500]:
                try:
                    soup = BeautifulSoup(resp, "html.parser")
                    title = soup.title.string.strip() if soup.title else ""
                except Exception:
                    pass
            with lock:
                results.append({"url": url, "status": code, "length": length, "title": title})
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(check, wl))
    return sorted(results, key=lambda x: (x["status"], -x["length"]))


# ──────────────────────────────────────────────────────────────────────
# Utility: run command without a shell, return (stdout, stderr, rc)
# ──────────────────────────────────────────────────────────────────────

def which_tool(tool: Any) -> Optional[str]:
    if tool is None or not str(tool).strip():
        return None
    return shutil.which(str(tool))


def command_available(tool: Any) -> bool:
    return which_tool(tool) is not None


def run_cmd(
    cmd: Union[str, Sequence[Any]],
    timeout: int = 120,
    cwd: Optional[Union[str, Path]] = None,
) -> Tuple[str, str, int]:
    if network_policy.subprocess_blocked():
        return (
            "",
            f"BLOCKED: network policy '{network_policy.current_mode()}' "
            "forbids subprocess execution",
            126,
        )
    if isinstance(cmd, str):
        try:
            args = shlex.split(cmd)
        except ValueError as exc:
            return "", f"INVALID COMMAND: {exc}", 2
    elif isinstance(cmd, (list, tuple)):
        args = [str(part) for part in cmd]
    else:
        return "", "INVALID COMMAND: expected a string or argument list", 2
    if not args:
        return "", "INVALID COMMAND: empty command", 2
    env = None
    proxy_url = _active_proxy_url()
    if proxy_url:
        env = dict(os.environ)
        for key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ):
            env[key] = proxy_url
        for key in ("NO_PROXY", "no_proxy"):
            env[key] = ""
        env["PENTX_NETWORK_PROXY"] = proxy_url
    try:
        proc = subprocess.run(args, shell=False, capture_output=True, text=True,
                              timeout=timeout, cwd=cwd, env=env)
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        return "", f"TIMEOUT after {timeout}s", 124
    except Exception as e:
        return "", f"EXCEPTION: {e}", 1


# ──────────────────────────────────────────────────────────────────────
# CLI entry: allow scripts to call helper functions
# ──────────────────────────────────────────────────────────────────────

def _cli():
    p = argparse.ArgumentParser(description="pentx common lib CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("port-scan", help="Fallback port scan")
    p_scan.add_argument("host")
    p_scan.add_argument("--ports", default="1-1000")
    p_scan.add_argument("--out-dir", default=".")
    p_scan.add_argument(
        "--engagement-mode",
        type=findings_schema.normalize_engagement_mode,
        default=None,
    )

    p_dir = sub.add_parser("dir-brute", help="Fallback dir brute")
    p_dir.add_argument("url")
    p_dir.add_argument("--wordlist", default="")
    p_dir.add_argument("--out-dir", default=".")
    p_dir.add_argument(
        "--engagement-mode",
        type=findings_schema.normalize_engagement_mode,
        default=None,
    )

    p_http = sub.add_parser("http", help="Raw HTTP request for PoC")
    p_http.add_argument("method", choices=["GET","POST","PUT","DELETE","OPTIONS","HEAD"])
    p_http.add_argument("url")
    p_http.add_argument("--data", default="")

    args = p.parse_args()

    if args.cmd == "port-scan":
        ports = []
        for part in args.ports.split(","):
            if "-" in part:
                a,b = map(int, part.split("-"))
                ports.extend(range(a,b+1))
            else:
                ports.append(int(part))
        open_ports = port_scan(args.host, ports)
        store = FindingsStore(Path(args.out_dir))
        if args.engagement_mode:
            store.set_evidence_context(engagement_mode=args.engagement_mode)
        for p, banner in open_ports:
            store.add(args.host, p, "network", "open-port", "Info", "Confirmed",
                      {"banner": banner}, f"Open port {p} on {args.host}")
        for p, banner in open_ports:
            print(f"{p}/tcp open  {banner}")

    elif args.cmd == "dir-brute":
        wl = []
        if args.wordlist and Path(args.wordlist).exists():
            wl = Path(args.wordlist).read_text().splitlines()
        found = dir_brute(args.url, wl)
        store = FindingsStore(Path(args.out_dir))
        if args.engagement_mode:
            store.set_evidence_context(engagement_mode=args.engagement_mode)
        for r in found:
            if r["status"] < 400:
                store.add(urlparse(args.url).hostname, 80, "web", "content-discovery",
                          "Low", "Potential", r, f"Found {r['url']} ({r['status']})")
                print(f"[{r['status']}] {r['length']}B  {r['url']}  {r['title']}")

    elif args.cmd == "http":
        req, resp, code = http_request(args.method, args.url, data=args.data or None)
        print(f"=== REQUEST ===\n{req}\n=== RESPONSE ({code}) ===\n{resp[:5000]}")

if __name__ == "__main__":
    _cli()