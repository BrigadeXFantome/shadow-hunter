#!/usr/bin/env python3
"""Mission state and default-first OODA controller for pentx."""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

from action_executor import ActionExecutor, ActionResult
from action_journal import (
    ActionJournal,
    JOURNAL_FILENAME,
    SUSPENDED,
)
import autonomy_mode
import notifications
from approvals import ApprovalError, ApprovalIntegrityError, ApprovalStatus
from baseline_calibration import CalibrationResult
from compensation import CompensationError, normalize_engagement_mode
from execution_backend import execution_backend_scope
from host_capabilities import PROFILE_AUTO, select_execution_profile
from mandate import MandateError, MandateMissing
from action_registry import ActionRegistry, ActionSpec
from confidence import (
    ConfidencePolicy,
    confidence_map_from_graph,
    stale_fact_ids,
)
from coverage_matrix import CoverageMatrix
from graph_events import (
    GRAPH_EVENTS_FILENAME,
    GraphError,
    GraphIntegrityError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    GraphWriteError,
)
from graph_ingest import GraphDelta, GraphIngestor
from graph_loader import DEFAULT_SNAPSHOT_FILENAME, GraphLoader
from graph_performance import PerformanceBudget
from mission_trace import TRACE_FILENAME, MissionTrace
from pentx_common import FindingsStore, PHASE_DIRECTORIES
from planner import Planner
from risk_engine import RiskManager
from risk_gate import GateStatus, RiskGate
from run_context import RunContext
from scope_context import ScopeContext
from scope_versions import (
    ScopeIntegrityError,
    ScopeVersionStore,
)
from session import SESSION_FILENAME, SessionRecord, SessionStore
from skill_pack import SkillPackRegistry
from storage_retention import (
    StorageRetentionConfig,
    StorageRetentionConfigError,
    resolve_storage_retention_config,
)
from target_profile import TargetProfile


DEFAULT_MAX_ITERATIONS = 5
DEFAULT_STOP_AFTER_NO_NEW = 2
DEFAULT_BUDGET_SECONDS = 1800


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _base_url(target: str, target_port: Optional[int] = None) -> str:
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"http://{text}"
    from urllib.parse import urlparse

    parsed = urlparse(text)
    host = parsed.hostname or text
    port = int(target_port) if target_port else parsed.port
    scheme = parsed.scheme or "http"
    if port and port not in (80, 443):
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def _findings_hash(findings: Iterable[Dict[str, Any]]) -> str:
    rows = []
    for finding in findings or []:
        rows.append(
            {
                "key": finding.get("key", ""),
                "status": finding.get("status", ""),
                "severity": finding.get("severity", ""),
                "cvss": finding.get("cvss", 0),
                "capability": finding.get("capability", ""),
            }
        )
    rows.sort(key=lambda item: str(item.get("key", "")))
    payload = json.dumps(rows, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


@dataclass
class MissionState:
    mission_id: str
    target: str
    goal: str
    out_dir: str
    status: str = "initialized"
    iteration: int = 0
    completed_actions: List[str] = field(default_factory=list)
    action_history: List[Dict[str, Any]] = field(default_factory=list)
    session_id: str = ""
    scope_context: Dict[str, Any] = field(default_factory=dict)
    mandate_id: str = ""
    mandate_nonce: str = ""
    mandate_status: str = "awaiting_mandate"
    mandate_expires_at: str = ""
    scope_version: int = 0
    scope_version_hash: str = ""
    human_authorization: Optional[Dict[str, Any]] = None
    human_authorizations: List[Dict[str, Any]] = field(default_factory=list)
    findings_hash: str = ""
    findings_count: int = 0
    finding_keys: List[str] = field(default_factory=list)
    operator_notices: List[Dict[str, Any]] = field(default_factory=list)
    resistance_observations: List[Dict[str, Any]] = field(default_factory=list)
    adaptive_profile: Dict[str, Any] = field(default_factory=dict)
    pending_approval_id: str = ""
    pending_action: str = ""
    branch_id: str = "main"
    branch_state: str = "active"
    circuit_breaker: Dict[str, Any] = field(default_factory=dict)
    suspension: Optional[Dict[str, Any]] = None
    no_new_rounds: int = 0
    stop_reason: str = ""
    error: Optional[str] = None
    started_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)
    finished_at: Optional[str] = None
    max_iterations: int = DEFAULT_MAX_ITERATIONS
    stop_after_no_new: int = DEFAULT_STOP_AFTER_NO_NEW
    budget_seconds: int = DEFAULT_BUDGET_SECONDS
    safe_mode: bool = False
    no_exploit: bool = False
    engagement_mode: Optional[str] = None
    target_profile: Dict[str, Any] = field(default_factory=dict)
    coverage: Dict[str, Any] = field(default_factory=dict)
    calibration: Dict[str, Any] = field(default_factory=dict)
    skill_packs: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mission_id": self.mission_id,
            "target": self.target,
            "goal": self.goal,
            "out_dir": self.out_dir,
            "status": self.status,
            "iteration": self.iteration,
            "completed_actions": list(self.completed_actions),
            "action_history": list(self.action_history),
            "session_id": self.session_id,
            "scope_context": dict(self.scope_context),
            "mandate_id": self.mandate_id,
            "mandate_nonce": self.mandate_nonce,
            "mandate_status": self.mandate_status,
            "mandate_expires_at": self.mandate_expires_at,
            "scope_version": int(self.scope_version),
            "scope_version_hash": self.scope_version_hash,
            "human_authorization": self.human_authorization,
            "human_authorizations": list(self.human_authorizations),
            "findings_hash": self.findings_hash,
            "findings_count": self.findings_count,
            "finding_keys": list(self.finding_keys),
            "operator_notices": list(self.operator_notices),
            "resistance_observations": list(self.resistance_observations),
            "adaptive_profile": dict(self.adaptive_profile),
            "pending_approval_id": self.pending_approval_id,
            "pending_action": self.pending_action,
            "branch_id": self.branch_id,
            "branch_state": self.branch_state,
            "circuit_breaker": dict(self.circuit_breaker),
            "suspension": (
                dict(self.suspension) if self.suspension is not None else None
            ),
            "no_new_rounds": self.no_new_rounds,
            "stop_reason": self.stop_reason,
            "error": self.error,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "finished_at": self.finished_at,
            "max_iterations": self.max_iterations,
            "stop_after_no_new": self.stop_after_no_new,
            "budget_seconds": self.budget_seconds,
            "safe_mode": self.safe_mode,
            "no_exploit": self.no_exploit,
            "engagement_mode": self.engagement_mode,
            "target_profile": dict(self.target_profile),
            "coverage": dict(self.coverage),
            "calibration": dict(self.calibration),
            "skill_packs": list(self.skill_packs),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "MissionState":
        raw_suspension = raw.get("suspension")
        suspension = dict(raw_suspension) if isinstance(raw_suspension, dict) else None
        return cls(
            mission_id=str(raw["mission_id"]),
            target=str(raw["target"]),
            goal=str(raw.get("goal", "RECON")),
            out_dir=str(raw.get("out_dir", "output")),
            status=str(raw.get("status", "initialized")),
            iteration=int(raw.get("iteration", 0)),
            completed_actions=[str(item) for item in raw.get("completed_actions", [])],
            action_history=list(raw.get("action_history", [])),
            session_id=str(raw.get("session_id", "")),
            scope_context=dict(raw.get("scope_context", {}) or {}),
            mandate_id=str(raw.get("mandate_id", "")),
            mandate_nonce=str(raw.get("mandate_nonce", "")),
            mandate_status=str(raw.get("mandate_status", "awaiting_mandate")),
            mandate_expires_at=str(raw.get("mandate_expires_at", "")),
            scope_version=int(raw.get("scope_version", 0) or 0),
            scope_version_hash=str(raw.get("scope_version_hash", "") or ""),
            human_authorization=raw.get("human_authorization"),
            human_authorizations=list(raw.get("human_authorizations", [])),
            findings_hash=str(raw.get("findings_hash", "")),
            findings_count=int(raw.get("findings_count", 0)),
            finding_keys=[str(item) for item in raw.get("finding_keys", [])],
            operator_notices=list(raw.get("operator_notices", [])),
            resistance_observations=list(raw.get("resistance_observations", [])),
            adaptive_profile=dict(raw.get("adaptive_profile", {})),
            pending_approval_id=str(raw.get("pending_approval_id", "")),
            pending_action=str(raw.get("pending_action", "")),
            branch_id=str(raw.get("branch_id", "main") or "main"),
            branch_state=str(raw.get("branch_state", "active") or "active"),
            circuit_breaker=dict(raw.get("circuit_breaker", {}) or {}),
            suspension=suspension,
            no_new_rounds=int(raw.get("no_new_rounds", 0)),
            stop_reason=str(raw.get("stop_reason", "")),
            error=raw.get("error"),
            started_at=str(raw.get("started_at", _utc_now())),
            updated_at=str(raw.get("updated_at", _utc_now())),
            finished_at=raw.get("finished_at"),
            max_iterations=int(raw.get("max_iterations", DEFAULT_MAX_ITERATIONS)),
            stop_after_no_new=int(raw.get("stop_after_no_new", DEFAULT_STOP_AFTER_NO_NEW)),
            budget_seconds=int(raw.get("budget_seconds", DEFAULT_BUDGET_SECONDS)),
            safe_mode=bool(raw.get("safe_mode", False)),
            no_exploit=bool(raw.get("no_exploit", False)),
            engagement_mode=normalize_engagement_mode(
                raw.get("engagement_mode")
            ),
            target_profile=dict(raw.get("target_profile", {}) or {}),
            coverage=dict(raw.get("coverage", {}) or {}),
            calibration=dict(raw.get("calibration", {}) or {}),
            skill_packs=[
                str(item) for item in (raw.get("skill_packs", []) or [])
            ],
            metadata=dict(raw.get("metadata", {})),
        )

    def save(self, path: Any) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        self.updated_at = _utc_now()
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True, default=str)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(payload)
        os.replace(tmp, target)

    @classmethod
    def load(cls, path: Any) -> "MissionState":
        return cls.from_dict(json.loads(Path(path).read_text()))

    def mark_completed(self, action_id: str) -> None:
        if action_id not in self.completed_actions:
            self.completed_actions.append(action_id)


class MissionController:
    def __init__(
        self,
        target: str,
        out_dir: Any = "output",
        goal: str = "RECON",
        *,
        gate: Optional[RiskGate] = None,
        context: Optional[RunContext] = None,
        manager: Optional[RiskManager] = None,
        registry: Optional[ActionRegistry] = None,
        planner: Optional[Planner] = None,
        executor: Optional[ActionExecutor] = None,
        fresh: bool = False,
        resume: bool = True,
        max_iterations: int = DEFAULT_MAX_ITERATIONS,
        stop_after_no_new: int = DEFAULT_STOP_AFTER_NO_NEW,
        budget_seconds: int = DEFAULT_BUDGET_SECONDS,
        data_policy: str = "canary",
        super_audit: bool = False,
        scope: Optional[Iterable[str]] = None,
        excluded: Optional[Iterable[str]] = None,
        ports: Optional[Iterable[int]] = None,
        scope_resolver: Optional[Callable[[str], Any]] = None,
        approve_plan: Optional[bool] = None,
        approve_actions: Optional[Iterable[str]] = None,
        autonomy: str = "co_pilot",
        session: Optional[SessionRecord] = None,
        session_root: Any = None,
        session_name: Optional[str] = None,
        session_id: Optional[str] = None,
        interactive: Optional[bool] = None,
        no_exploit: bool = False,
        safe_mode: bool = False,
        fast: bool = False,
        skip_nmap: bool = False,
        skip_nuclei: bool = False,
        no_rea: bool = False,
        target_port: Optional[int] = None,
        wait_approval: bool = False,
        approval_timeout: int = 300,
        approval_poll_interval: float = 1.0,
        approval_id: Optional[str] = None,
        skill_packs: Optional[Iterable[str]] = None,
        calibrator: Optional[Any] = None,
        compensation_controller: Optional[Any] = None,
        compensation_plans: Optional[Any] = None,
        engagement_mode: Optional[str] = None,
        confidence_policy: Optional[Any] = None,
        retention_config: Optional[StorageRetentionConfig] = None,
        config_path: Optional[Any] = None,
        scope_version_store: Optional[Any] = None,
        scope_store: Optional[Any] = None,
        scope_policy: Any = None,
        proxy_url: Optional[str] = None,
        execution_profile: Optional[str] = PROFILE_AUTO,
    ):
        self.target = str(target)
        self.execution_selection = select_execution_profile(execution_profile)
        self.execution_profile = self.execution_selection.selected_profile
        self._requested_engagement_mode = normalize_engagement_mode(
            engagement_mode
        )
        self.engagement_mode = self._requested_engagement_mode
        if retention_config is None:
            self.retention_config = resolve_storage_retention_config(
                config_path=config_path
            )
        elif isinstance(retention_config, StorageRetentionConfig):
            if config_path is not None:
                raise StorageRetentionConfigError(
                    "config_path cannot be combined with retention_config"
                )
            self.retention_config = retention_config
        else:
            raise StorageRetentionConfigError(
                "retention_config must be a StorageRetentionConfig"
            )
        self.confidence_policy = ConfidencePolicy.from_value(confidence_policy)
        self.target_port = int(target_port) if target_port else None
        self.goal = str(goal or "RECON").upper()
        self.fresh = bool(fresh)
        self.resume = bool(resume)
        base_out = Path(out_dir)
        self.session_store = SessionStore(
            session_root if session_root is not None else base_out / "sessions"
        )
        self.session: SessionRecord
        if session is not None:
            self.session = session
            self.session.target = self.target
            self.session.goal = self.goal
            self.out_dir = Path(self.session.workspace)
            self.session_store.register(self.session)
        else:
            self.out_dir = base_out
            self.session = self._open_or_create_session(
                base_out,
                fresh=self.fresh,
                resume=self.resume,
                session_name=session_name,
                session_id=session_id,
            )
            self.out_dir = Path(self.session.workspace)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.manager = manager or (gate.manager if gate is not None else RiskManager())
        self.gate = gate
        if self.gate is not None:
            self.gate.session_id = self.session.session_id
            self.gate.mission_id = ""
            self.gate.mandate_id = ""
            self.gate.refresh_mandate()
            audit = getattr(self.gate, "audit", None)
            if audit is not None:
                audit_path = Path(audit.path)
                target_audit = self.out_dir / "gate-audit.jsonl"
                if audit_path.name == "gate-audit.jsonl" and audit_path != target_audit:
                    audit.path = target_audit
            channel = getattr(self.gate, "approval_channel", None)
            ledger = getattr(channel, "ledger", None)
            if ledger is not None:
                ledger_path = Path(ledger.path)
                target_ledger = self.out_dir / "mission" / "approvals.jsonl"
                default_ledger = base_out / "mission" / "approvals.jsonl"
                try:
                    is_default = ledger_path.resolve() == default_ledger.resolve()
                except OSError:
                    is_default = ledger_path == default_ledger
                if is_default and ledger_path != target_ledger:
                    from approvals import ApprovalLedger, LocalApprovalChannel

                    self.gate.approval_channel = LocalApprovalChannel(
                        ApprovalLedger(target_ledger)
                    )
        if context is not None:
            self.context = context
            self.context.out_dir = self.out_dir
        else:
            self.context = RunContext.create(
                self.target,
                self.out_dir,
                _base_url(self.target, self.target_port),
                goal=self.goal,
                gate=gate,
                safe_mode=safe_mode,
            )
        self.base_registry = registry or ActionRegistry()
        self.skill_pack_registry = SkillPackRegistry(self.base_registry)
        if isinstance(skill_packs, str):
            requested_packs = [skill_packs]
        else:
            requested_packs = [
                str(item).strip()
                for item in (skill_packs or [])
                if str(item).strip()
            ]
        self._skill_packs_explicit = bool(requested_packs)
        self.skill_packs = self.skill_pack_registry.resolve(
            requested_packs or None
        )
        self._pack_actions: Dict[str, ActionSpec] = {}
        self._rebuild_registry()
        self._planner_provided = planner is not None
        if planner is not None:
            self.planner = planner
            self.cards = tuple(
                getattr(planner, "cards", ())
                or self.skill_pack_registry.cards_for(self.skill_packs)
            )
        else:
            self.cards = tuple(
                self.skill_pack_registry.cards_for(self.skill_packs)
            )
            self.planner = Planner(self.registry, cards=self.cards)
        self.profile: Optional[TargetProfile] = None
        self.coverage: Optional[CoverageMatrix] = None
        if executor is not None:
            self.executor = executor
            if self.engagement_mode is not None:
                setter = getattr(self.executor, "set_engagement_mode", None)
                if callable(setter):
                    setter(self.engagement_mode)
        else:
            self.executor = ActionExecutor(
                self.target,
                self.out_dir,
                self.context.base_url,
                self.context,
                gate=gate,
                registry=self.registry,
                safe_mode=safe_mode,
                no_exploit=no_exploit,
                fast=fast,
                skip_nmap=skip_nmap,
                skip_nuclei=skip_nuclei,
                no_rea=no_rea,
                compensation_controller=compensation_controller,
                compensation_plans=compensation_plans,
                engagement_mode=self.engagement_mode,
            )
        self.max_iterations = int(max_iterations)
        self.stop_after_no_new = int(stop_after_no_new)
        self.budget_seconds = int(budget_seconds)
        self.data_policy = str(data_policy)
        self.super_audit = bool(super_audit)
        self.scope = list(scope or [])
        self.excluded = list(excluded or [])
        self.ports = list(ports or [])
        self.scope_resolver = scope_resolver
        if self.gate is not None and scope_resolver is not None:
            self.gate.scope_resolver = scope_resolver
        self.approve_plan = approve_plan
        self.approve_actions = [
            str(item).strip().upper()
            for item in (approve_actions or [])
            if str(item).strip()
        ]
        self.autonomy_input = str(autonomy or "co_pilot").strip().lower()
        normalized_autonomy = autonomy_mode.normalize_mode(
            self.autonomy_input, allow_legacy=True
        )
        if normalized_autonomy is None:
            raise ValueError("autonomy must be co_pilot or auto_pilot")
        self.autonomy = normalized_autonomy
        self.autonomy_legacy = autonomy_mode.is_legacy_mode_alias(
            self.autonomy_input
        )
        self.interactive = (
            sys.stdin.isatty() and sys.stdout.isatty()
            if interactive is None
            else bool(interactive)
        )
        self.no_exploit = bool(no_exploit)
        self.safe_mode = bool(safe_mode)
        self.fast = bool(fast)
        self.skip_nmap = bool(skip_nmap)
        self.skip_nuclei = bool(skip_nuclei)
        self.no_rea = bool(no_rea)
        self.wait_approval = bool(wait_approval)
        self.approval_timeout = max(1, int(approval_timeout))
        self.approval_poll_interval = max(0.01, float(approval_poll_interval))
        self.resume_approval_id = str(approval_id or "").strip()
        self.branch_id = str(
            getattr(self.gate, "branch_id", "") or "main"
        ).strip() or "main"
        self.calibrator = calibrator
        self.mission_dir = self.out_dir / "mission"
        effective_scope_policy = scope_policy
        if effective_scope_policy is None and self.gate is not None:
            effective_scope_policy = getattr(self.gate, "scope_policy", None)
        self.scope_policy = (
            copy.deepcopy(effective_scope_policy)
            if effective_scope_policy is not None
            else None
        )
        selected_scope_store = (
            scope_version_store if scope_version_store is not None else scope_store
        )
        if selected_scope_store is None and self.gate is not None:
            selected_scope_store = getattr(
                self.gate, "scope_version_store", None
            ) or getattr(self.gate, "scope_store", None)
        if selected_scope_store is None:
            selected_scope_store = self.mission_dir / "scope_versions.jsonl"
        if isinstance(selected_scope_store, (str, Path)):
            selected_scope_store = ScopeVersionStore(
                selected_scope_store,
                clock=getattr(self.gate, "clock", None),
                policy=effective_scope_policy,
            )
        self.scope_version_store = selected_scope_store
        self.scope_store = selected_scope_store
        self.proxy_url = str(proxy_url).strip() if proxy_url else None
        self._traffic_proxy: Optional[Any] = None
        if self.gate is not None:
            self.gate._mode_ledger_path_override = (
                self.mission_dir / autonomy_mode.MODE_LEDGER_FILENAME
            )
            audit = getattr(self.gate, "audit", None)
            if audit is not None and hasattr(audit, "configure_retention"):
                audit.configure_retention(
                    self.retention_config,
                    self.mission_dir / "retention.jsonl",
                )
        self.state_path = self.mission_dir / "state.json"
        self.execution_path = self.mission_dir / "execution.json"
        self.profile_path = self.mission_dir / "target-profile.json"
        self.coverage_path = self.mission_dir / "coverage.json"
        self.trace_path = self.mission_dir / TRACE_FILENAME
        self.trace: Optional[MissionTrace] = None
        self.journal_path = self.mission_dir / JOURNAL_FILENAME
        self.journal: Optional[ActionJournal] = None
        self.graph_dir = self.mission_dir / "graph"
        self.graph_events_path = self.graph_dir / GRAPH_EVENTS_FILENAME
        self.graph_snapshot_path = self.graph_dir / DEFAULT_SNAPSHOT_FILENAME
        self.graph_export_path = self.graph_dir / "graph-export.json"
        self.graph_loader: Optional[GraphLoader] = None
        self.graph_ingestor: Optional[GraphIngestor] = None
        self.graph_delta: Optional[GraphDelta] = None
        self._graph_unavailable = False
        self._graph_last_snapshot_phase = 0
        self._graph_last_snapshot_version = -1
        self._graph_snapshot_written_at = ""
        self._graph_gate_version = ""
        self._graph_policy_version_seen = ""
        self._graph_invalidation_initialized = False
        self._last_mandate_fingerprint: Optional[str] = None
        self._last_scope_fingerprint: Optional[str] = None
        self._graph_scope_fingerprint = ""
        self._performance_budget = PerformanceBudget.from_environment()
        self._graph_load_ms = 0.0
        self._graph_last_plan_ms = 0.0
        self._graph_performance_degraded = False
        self._graph_performance_reasons: List[str] = []
        self._started_monotonic: Optional[float] = None
        self._refresh_technique_actions()

    @property
    def last_graph_delta(self) -> Optional[GraphDelta]:
        return self.graph_delta

    def _graph_confidence_summary(
        self,
        graph: Any,
        *,
        now: Any = None,
        policy: Any = None,
    ) -> Dict[str, Any]:
        active_policy = ConfidencePolicy.from_value(
            policy if policy is not None else self.confidence_policy
        )
        stale = stale_fact_ids(graph, now=now, policy=active_policy)
        stale_node_ids = sorted(str(item) for item in stale.get("nodes", ()))
        stale_edge_ids = sorted(str(item) for item in stale.get("edges", ()))
        conflict_nodes = 0
        conflict_edges = 0
        total_nodes = 0
        total_edges = 0
        versions = set()
        confidences: List[float] = []
        for node in graph.nodes():
            total_nodes += 1
            confidences.append(float(node.confidence))
            if node.conflict_state == "conflict":
                conflict_nodes += 1
            props = node.properties if isinstance(node.properties, Mapping) else {}
            model = props.get("confidence_model")
            if isinstance(model, Mapping) and model.get("policy_version"):
                versions.add(str(model.get("policy_version")))
        for edge in graph.edges():
            total_edges += 1
            confidences.append(float(edge.confidence))
            if edge.conflict_state == "conflict":
                conflict_edges += 1
            props = edge.properties if isinstance(edge.properties, Mapping) else {}
            model = props.get("confidence_model")
            if isinstance(model, Mapping) and model.get("policy_version"):
                versions.add(str(model.get("policy_version")))
        if getattr(graph, "policy_version", ""):
            policy_version = str(graph.policy_version)
        elif versions:
            policy_version = sorted(versions)[-1]
        else:
            policy_version = str(active_policy.version)
        return {
            "policy_version": policy_version,
            "policy_versions": sorted(versions),
            "stale_nodes": len(stale_node_ids),
            "stale_edges": len(stale_edge_ids),
            "stale_node_ids": stale_node_ids,
            "stale_edge_ids": stale_edge_ids,
            "conflict_nodes": conflict_nodes,
            "conflict_edges": conflict_edges,
            "node_count": total_nodes,
            "edge_count": total_edges,
            "min_confidence": (
                round(min(confidences), 6) if confidences else 0.0
            ),
            "max_confidence": (
                round(max(confidences), 6) if confidences else 0.0
            ),
        }

    @staticmethod
    def _node_model(node: Any) -> Dict[str, Any]:
        props = node.properties if isinstance(node.properties, Mapping) else {}
        model = props.get("confidence_model")
        return dict(model) if isinstance(model, Mapping) else {}

    @staticmethod
    def _edge_model(edge: Any) -> Dict[str, Any]:
        props = edge.properties if isinstance(edge.properties, Mapping) else {}
        model = props.get("confidence_model")
        return dict(model) if isinstance(model, Mapping) else {}

    def _graph_confidence_map(
        self,
        state: MissionState,
        findings: Iterable[Dict[str, Any]],
        *,
        now: Any = None,
        policy: Any = None,
    ) -> Dict[str, Dict[str, Any]]:
        if self._graph_unavailable or self.graph_loader is None:
            return {}
        findings_list = list(findings or [])
        mapping = confidence_map_from_graph(
            self.graph_loader.graph,
            findings_list,
            now=now if now is not None else _utc_now(),
            policy=policy if policy is not None else self.confidence_policy,
        )
        explicit_keys = {
            str(item.get("key"))
            for item in findings_list
            if isinstance(item, Mapping)
            and item.get("key")
            and ("confidence" in item or "trust" in item)
        }
        if not explicit_keys:
            return {}
        return {
            key: value
            for key, value in mapping.items()
            if key in explicit_keys
        }

    @staticmethod
    def _planner_accepts(method: Any, name: str) -> bool:
        try:
            signature = inspect.signature(method)
        except (TypeError, ValueError):
            return False
        if name in signature.parameters:
            return True
        return any(
            parameter.kind == inspect.Parameter.VAR_KEYWORD
            for parameter in signature.parameters.values()
        )

    def _sync_graph_invalidation(self, state: MissionState) -> None:
        loader = self.graph_loader
        if loader is None:
            return
        graph = loader.graph
        version = str(int(graph.graph_version))
        policy_version = str(
            getattr(graph, "policy_version", "")
            or self.confidence_policy.version
        )
        previous_version = self._graph_gate_version
        previous_policy = self._graph_policy_version_seen
        first = not self._graph_invalidation_initialized
        graph_changed = not first and version != previous_version
        policy_changed = not first and policy_version != previous_policy
        if self.gate is not None:
            try:
                self.gate.graph_version = version
                self.gate.asset_graph_version = version
            except Exception:
                pass
            if graph_changed:
                invalidate = getattr(self.gate, "invalidate_graph", None)
                if callable(invalidate):
                    invalidate("graph_version_changed")
            if policy_changed:
                invalidate = getattr(self.gate, "invalidate_policy", None)
                if callable(invalidate):
                    invalidate("confidence_policy_changed")
        if graph_changed or policy_changed:
            self.context.clear_authorization_cache()
            reason = (
                "graph_version_changed"
                if graph_changed
                else "confidence_policy_changed"
            )
            self._invalidate_planner_cost_cache(reason)
            metadata = self._update_graph_metadata(state)
            invalidation = {
                "kind": reason,
                "previous_graph_version": previous_version,
                "graph_version": version,
                "previous_policy_version": previous_policy,
                "policy_version": policy_version,
                "at": _utc_now(),
            }
            metadata["last_invalidation"] = invalidation
            state.metadata["invalidation"] = invalidation
        self._graph_gate_version = version
        self._graph_policy_version_seen = policy_version
        self._graph_invalidation_initialized = True

    def _sync_scope_invalidation(self, state: MissionState) -> None:
        fingerprint = self._scope_fingerprint_value(state)
        self._graph_scope_fingerprint = fingerprint
        if (
            self._last_scope_fingerprint is not None
            and fingerprint != self._last_scope_fingerprint
        ):
            if self.gate is not None:
                invalidate = getattr(self.gate, "invalidate_scope", None)
                if callable(invalidate):
                    invalidate("scope_changed")
            self.context.clear_authorization_cache()
            self._invalidate_planner_cost_cache("scope_changed")
            invalidation = {
                "kind": "scope_changed",
                "at": _utc_now(),
            }
            state.metadata["invalidation"] = invalidation
            if state.metadata.get("graph") is not None:
                self._graph_metadata(state)["last_invalidation"] = invalidation
        self._last_scope_fingerprint = fingerprint

    def _graph_metadata(self, state: MissionState) -> Dict[str, Any]:
        metadata = state.metadata.get("graph")
        if not isinstance(metadata, dict):
            metadata = {}
            state.metadata["graph"] = metadata
        return metadata

    def _invalidate_planner_cost_cache(self, reason: str) -> None:
        invalidate = getattr(self.planner, "invalidate_cost_cache", None)
        if callable(invalidate):
            try:
                invalidate(reason)
            except Exception:
                pass

    def _planner_cost_cache_stats(self) -> Dict[str, Any]:
        stats = getattr(self.planner, "cost_cache_stats", None)
        if not callable(stats):
            return {}
        try:
            value = stats()
        except Exception:
            return {}
        return dict(value) if isinstance(value, Mapping) else {}

    def _performance_metadata(
        self, metadata: Dict[str, Any]
    ) -> Dict[str, Any]:
        performance = metadata.get("performance")
        if not isinstance(performance, dict):
            performance = {}
            metadata["performance"] = performance
        performance["mode"] = (
            "degraded" if self._graph_performance_degraded else "normal"
        )
        performance["budget"] = self._performance_budget.to_dict()
        performance["graph_load_ms"] = round(float(self._graph_load_ms), 3)
        performance["last_plan_ms"] = round(
            float(self._graph_last_plan_ms), 3
        )
        performance["reasons"] = list(self._graph_performance_reasons)
        cache_stats = self._planner_cost_cache_stats()
        if cache_stats:
            performance["cost_cache"] = cache_stats
        performance.setdefault("last_benchmark", None)
        return performance

    def _set_performance_degraded(
        self,
        state: MissionState,
        reason_code: str,
        message: str = "",
        *,
        notice: bool = True,
    ) -> None:
        self._graph_performance_degraded = True
        if reason_code and reason_code not in self._graph_performance_reasons:
            self._graph_performance_reasons.append(reason_code)
        metadata = self._update_graph_metadata(state)
        performance = self._performance_metadata(metadata)
        if message or reason_code:
            performance["last_violation"] = {
                "reason_code": str(reason_code or ""),
                "message": str(message or reason_code or ""),
                "at": _utc_now(),
            }
        metadata["degraded"] = True
        if notice:
            text = (
                "performance budget exceeded; using cached plan costs and "
                "greedy selection while preserving safety checks"
            )
            if self._append_graph_notice(
                state,
                "graph_performance_degraded",
                text,
                mode="degraded",
                impact_class="performance",
            ):
                print(f"  [GRAPH] {text}")

    def _record_graph_load_performance(
        self, state: MissionState, load_ms: float
    ) -> None:
        self._graph_load_ms = max(0.0, float(load_ms))
        exceeded, message = self._performance_budget.graph_exceeded(
            self._graph_load_ms, 0.0
        )
        if exceeded:
            self._set_performance_degraded(
                state,
                "graph_load_plan_budget",
                message,
            )
        else:
            self._update_graph_metadata(state)

    def _record_plan_performance(
        self, state: MissionState, plan_ms: float
    ) -> None:
        self._graph_last_plan_ms = max(0.0, float(plan_ms))
        graph_exceeded, graph_message = (
            self._performance_budget.graph_exceeded(
                self._graph_load_ms, self._graph_last_plan_ms
            )
        )
        plan_exceeded, plan_message = (
            self._performance_budget.planner_exceeded(
                self._graph_last_plan_ms
            )
        )
        if graph_exceeded:
            self._set_performance_degraded(
                state,
                "graph_load_plan_budget",
                graph_message,
            )
        elif plan_exceeded:
            self._set_performance_degraded(
                state,
                "planner_decision_budget",
                plan_message,
            )
        else:
            self._update_graph_metadata(state)

    def _scope_fingerprint_value(self, state: MissionState) -> str:
        data = {
            "scope_context": state.scope_context,
            "scope": self.scope,
            "excluded": self.excluded,
            "ports": self.ports,
        }
        try:
            return json.dumps(
                data, sort_keys=True, separators=(",", ":"), default=str
            )
        except Exception:
            return repr(data)

    def _append_graph_notice(
        self,
        state: MissionState,
        reason_code: str,
        notice: str,
        *,
        mode: str = "observe",
        impact_class: str = "",
    ) -> bool:
        text = str(notice or "").strip()
        if not text:
            return False
        for existing in state.operator_notices:
            if (
                isinstance(existing, dict)
                and existing.get("reason_code") == reason_code
                and existing.get("notice") == text
            ):
                return False
        state.operator_notices.append(
            {
                "action_id": "asset_graph",
                "mode": mode,
                "impact_class": impact_class,
                "notice": text,
                "reason_code": reason_code,
            }
        )
        return True

    def _update_graph_metadata(
        self,
        state: MissionState,
        *,
        status: Optional[str] = None,
        error: str = "",
    ) -> Dict[str, Any]:
        metadata = self._graph_metadata(state)
        metadata.setdefault("events_path", str(self.graph_events_path))
        metadata.setdefault("snapshot_path", str(self.graph_snapshot_path))
        metadata.setdefault("warnings", [])
        loader = self.graph_loader
        if loader is not None:
            graph = loader.graph
            snapshot_path = self.graph_snapshot_path
            written = self._graph_last_snapshot_version >= 0
            snapshot_status = (
                "written" if written else loader.snapshot_status
            )
            graph_now = _utc_now()
            confidence_summary = self._graph_confidence_summary(
                graph, now=graph_now, policy=self.confidence_policy
            )
            policy_version = str(
                getattr(graph, "policy_version", "")
                or self.confidence_policy.version
            )
            metadata.update(
                {
                    "graph_version": int(graph.graph_version),
                    "nodes": len(graph.nodes()),
                    "edges": len(graph.edges()),
                    "evidence_nodes": len(graph.nodes("Evidence")),
                    "finding_nodes": len(graph.nodes("Finding")),
                    "event_count": len(loader.events),
                    "policy_version": policy_version,
                    "confidence_policy_version": policy_version,
                    "confidence": confidence_summary,
                    "snapshot": {
                        "path": str(snapshot_path),
                        "status": snapshot_status,
                        "load_status": loader.snapshot_status,
                        "fallback": bool(loader.snapshot_fallback),
                        "error": str(loader.snapshot_error or ""),
                        "loaded_version": int(loader.snapshot_loaded_version),
                        "written_version": int(self._graph_last_snapshot_version),
                        "written_at": self._graph_snapshot_written_at,
                        "phase": int(self._graph_last_snapshot_phase),
                    },
                }
            )
            ingestor = self.graph_ingestor
            if ingestor is not None and ingestor.last_invalidation:
                metadata["last_invalidation"] = dict(
                    ingestor.last_invalidation
                )
            state.metadata["confidence_policy_version"] = policy_version
        if status is not None:
            metadata["status"] = status
        elif not metadata.get("status"):
            metadata["status"] = "ok"
        if error:
            metadata["error"] = error
        self._performance_metadata(metadata)
        metadata.setdefault(
            "export",
            {
                "path": str(self.graph_export_path),
                "status": "pending",
            },
        )
        snapshot = metadata.get("snapshot")
        fallback = bool(
            isinstance(snapshot, dict) and snapshot.get("fallback")
        )
        performance = metadata.get("performance")
        performance_degraded = bool(
            isinstance(performance, dict)
            and performance.get("mode") == "degraded"
        )
        metadata["degraded"] = bool(
            metadata.get("status") != "ok"
            or error
            or fallback
            or performance_degraded
        )
        status_value = str(metadata.get("status", "") or "")
        error_value = str(metadata.get("error", "") or "")
        hard_failure = bool(
            status_value == "read_only"
            or "Integrity-Error" in error_value
        )
        metadata["graph_degraded"] = bool(
            not hard_failure
            and (
                status_value == "degraded"
                or fallback
                or performance_degraded
            )
        )
        return metadata

    def _graph_degraded_value(self, state: MissionState) -> bool:
        if self._graph_unavailable:
            return False
        metadata = self._graph_metadata(state)
        status_value = str(metadata.get("status", "") or "")
        error_value = str(metadata.get("error", "") or "")
        if status_value == "read_only" or "Integrity-Error" in error_value:
            return False
        if bool(metadata.get("graph_degraded", False)):
            return True
        if status_value == "degraded":
            return True
        snapshot = metadata.get("snapshot")
        if isinstance(snapshot, dict) and bool(snapshot.get("fallback")):
            return True
        performance = metadata.get("performance")
        if (
            isinstance(performance, dict)
            and performance.get("mode") == "degraded"
        ):
            return True
        return bool(self._graph_performance_degraded)

    def _record_planner_fallback(self, state: MissionState, plan: Any) -> None:
        if plan is None:
            return
        action_id = str(
            getattr(plan, "action_id", "")
            or getattr(getattr(plan, "action", None), "action_id", "")
            or ""
        )
        degraded = bool(getattr(plan, "degraded", False))
        fallback_reason = str(getattr(plan, "fallback_reason", "") or "")
        graph_degraded = bool(getattr(plan, "graph_degraded", False))
        state.metadata["planner"] = {
            "action_id": action_id,
            "degraded": degraded,
            "fallback_reason": fallback_reason,
            "graph_degraded": graph_degraded,
        }
        if graph_degraded:
            metadata = self._update_graph_metadata(state)
            if metadata.get("status") != "read_only":
                metadata["graph_degraded"] = True
            text = (
                "asset graph degraded; using greedy planner fallback while "
                "preserving safety checks"
            )
            if self._append_graph_notice(
                state,
                "graph_degraded",
                text,
                mode="degraded",
                impact_class="performance",
            ):
                print(f"  [GRAPH] {text}")
        if degraded:
            reason = fallback_reason or "degraded_mode"
            text = (
                f"planner degraded fallback: {reason}; using greedy selection "
                "while preserving safety checks"
            )
            if self._append_graph_notice(
                state,
                "planner_degraded_fallback",
                text,
                mode="degraded",
                impact_class="performance",
            ):
                print(f"  [PLANNER] {text}")

    def _record_graph_degraded(
        self,
        state: MissionState,
        reason_code: str,
        notice: str,
        *,
        impact_class: str = "",
    ) -> None:
        metadata = self._update_graph_metadata(state)
        if metadata.get("status") != "read_only":
            metadata["status"] = "degraded"
            metadata["degraded"] = True
            metadata["graph_degraded"] = True
        metadata["last_warning"] = str(notice or "")
        if self._append_graph_notice(
            state,
            reason_code,
            notice,
            mode="observe",
            impact_class=impact_class,
        ):
            print(f"  [GRAPH] {notice}")

    def _mark_graph_failure(
        self,
        state: MissionState,
        exc: BaseException,
        *,
        status: str = "read_only",
    ) -> None:
        message = str(exc) or "asset graph integrity failure"
        if "Integrity-Error" not in message:
            message = f"Integrity-Error: {message}"
        self._graph_unavailable = True
        state.status = "halted"
        state.safe_mode = True
        state.stop_reason = message
        state.error = message
        metadata = self._update_graph_metadata(
            state, status=status, error=message
        )
        metadata["last_failure_at"] = _utc_now()
        if self._append_graph_notice(
            state,
            "graph_integrity_error",
            message,
            mode="safe",
            impact_class="integrity",
        ):
            print(f"  [GRAPH] {message}")

    def _ensure_graph(
        self, state: MissionState
    ) -> Optional[GraphLoader]:
        if self._graph_unavailable:
            return None
        if self.graph_loader is not None:
            return self.graph_loader
        loader = GraphLoader(
            self.graph_events_path,
            self.graph_snapshot_path,
            mission_id=state.mission_id,
            actor="mission-graph",
            retention_config=self.retention_config,
        )
        self.graph_loader = loader
        load_started = time.monotonic()
        try:
            loader.load()
        except GraphError as exc:
            self._mark_graph_failure(state, exc, status="read_only")
            return None
        except Exception as exc:
            self._mark_graph_failure(state, exc, status="read_only")
            return None
        load_ms = (time.monotonic() - load_started) * 1000.0
        self.graph_ingestor = GraphIngestor(loader, actor="mission-graph")
        self._sync_graph_invalidation(state)
        if loader.snapshot_fallback:
            self._set_performance_degraded(
                state,
                "snapshot_fallback",
                "snapshot fallback active",
                notice=False,
            )
            self._record_graph_degraded(
                state,
                "graph_snapshot_fallback",
                "asset graph snapshot fallback: "
                f"{loader.snapshot_error or 'invalid snapshot'}",
            )
        self._record_graph_load_performance(state, load_ms)
        if loader.truncated_tail or loader.graph.read_only:
            reason = loader.graph.read_only_reason or (
                "event log has a truncated tail; explicit repair is required"
            )
            if "Integrity-Error" not in reason:
                reason = f"Integrity-Error: {reason}"
            self._mark_graph_failure(
                state, GraphIntegrityError(reason), status="read_only"
            )
            return None
        self._update_graph_metadata(state)
        return loader

    def _reconcile_graph_policy(
        self,
        ingestor: GraphIngestor,
        event_time: str,
    ) -> None:
        loader = self.graph_loader
        if loader is None:
            return
        desired = str(self.confidence_policy.version)
        current = str(getattr(loader.graph, "policy_version", "") or "")
        if current == desired:
            return
        ingestor.record_policy_change(
            desired,
            reason="confidence_policy_changed",
            timestamp=event_time,
            policy=self.confidence_policy,
            refresh=False,
        )

    @staticmethod
    def _merge_confidence_delta(
        delta: GraphDelta,
        refresh: Mapping[str, Any],
    ) -> None:
        for node_id in refresh.get("changed_node_ids", ()) or ():
            text = str(node_id)
            if text not in delta.updated_node_ids:
                delta.updated_node_ids.append(text)
        for edge_id in refresh.get("changed_edge_ids", ()) or ():
            text = str(edge_id)
            if text not in delta.updated_edge_ids:
                delta.updated_edge_ids.append(text)

    def _sync_graph(
        self,
        state: MissionState,
        findings: Iterable[Dict[str, Any]],
        *,
        snapshot: bool = False,
    ) -> bool:
        if self._graph_unavailable:
            return False
        loader = self._ensure_graph(state)
        if loader is None or self.graph_ingestor is None:
            return False
        self._sync_graph_invalidation(state)
        ingestor = self.graph_ingestor
        version_before = int(loader.graph.graph_version)
        graph_now = _utc_now()
        previous_status = str(
            self._graph_metadata(state).get("status", "ok") or "ok"
        )
        try:
            delta = ingestor.sync(
                findings=list(findings or []),
                live_hosts=self._live_hosts(),
                snapshot=False,
                timestamp=graph_now,
            )
            self._reconcile_graph_policy(ingestor, graph_now)
            refresh = ingestor.refresh_confidence(
                timestamp=graph_now,
                policy=self.confidence_policy,
            )
            self._merge_confidence_delta(delta, refresh)
            delta.ending_version = int(loader.graph.graph_version)
        except (GraphReadOnlyError, GraphIntegrityError) as exc:
            self._mark_graph_failure(state, exc, status="read_only")
            return False
        except GraphWriteError as exc:
            message = str(exc) or "graph write failed"
            if "Integrity-Error" not in message:
                message = f"Integrity-Error: {message}"
            self._graph_unavailable = True
            state.status = "halted"
            state.safe_mode = True
            state.stop_reason = message
            state.error = message
            self._update_graph_metadata(
                state, status="degraded", error=message
            )
            if self._append_graph_notice(
                state,
                "graph_write_error",
                message,
                mode="safe",
                impact_class="integrity",
            ):
                print(f"  [GRAPH] {message}")
            return False
        except (GraphSecretError, GraphValidationError, GraphError, OSError) as exc:
            if int(loader.graph.graph_version) != version_before:
                message = str(exc) or "graph ingest failed"
                if "Integrity-Error" not in message:
                    message = f"Integrity-Error: {message}"
                self._mark_graph_failure(
                    state, GraphIntegrityError(message), status="read_only"
                )
            else:
                self._record_graph_degraded(
                    state,
                    "graph_ingest_error",
                    f"asset graph ingest rejected: "
                    f"{type(exc).__name__}: {exc}",
                )
            return False
        self.graph_delta = delta
        metadata = self._update_graph_metadata(state)
        metadata["last_sync_at"] = graph_now
        metadata["last_delta"] = delta.summary()
        metadata["warnings"] = list(delta.warnings)
        metadata["missing_correlations"] = list(delta.missing_correlations)
        metadata["uncertainties"] = list(delta.uncertainties)
        if loader.snapshot_fallback or previous_status == "degraded":
            status = "degraded"
        else:
            status = "ok"
        self._update_graph_metadata(state, status=status)
        self._sync_graph_invalidation(state)
        self._update_graph_metadata(state)
        if snapshot:
            self._snapshot_graph(state, phase=self._graph_current_phase(state))
        return True

    def _snapshot_graph(
        self,
        state: MissionState,
        *,
        phase: int = 0,
    ) -> bool:
        if self._graph_unavailable:
            return False
        loader = self._ensure_graph(state)
        if loader is None:
            return False
        try:
            result = loader.write_snapshot()
        except (GraphReadOnlyError, GraphIntegrityError) as exc:
            self._mark_graph_failure(state, exc, status="read_only")
            return False
        except (GraphWriteError, GraphError, OSError) as exc:
            self._record_graph_degraded(
                state,
                "graph_snapshot_failed",
                f"asset graph snapshot failed: {type(exc).__name__}: {exc}",
            )
            return False
        version = int(loader.graph.graph_version)
        self._graph_last_snapshot_version = version
        self._graph_last_snapshot_phase = max(
            self._graph_last_snapshot_phase, int(phase)
        )
        self._graph_snapshot_written_at = str(
            result.get("written_at", "") if isinstance(result, dict) else ""
        ) or _utc_now()
        previous_status = str(
            self._graph_metadata(state).get("status", "ok") or "ok"
        )
        status = (
            "degraded"
            if loader.snapshot_fallback or previous_status == "degraded"
            else "ok"
        )
        metadata = self._update_graph_metadata(state, status=status)
        metadata["last_snapshot_at"] = self._graph_snapshot_written_at
        return True

    def _graph_action_phase(self, action_id: str) -> int:
        spec = self.registry.get(action_id) if self.registry is not None else None
        if spec is None:
            return 0
        try:
            return int(spec.phase)
        except (TypeError, ValueError):
            return 0

    def _graph_current_phase(self, state: MissionState) -> int:
        phases = [
            self._graph_action_phase(action_id)
            for action_id in state.completed_actions
        ]
        return max(phases) if phases else 0

    def _finalize_graph(self, state: MissionState) -> None:
        if self._graph_unavailable:
            return
        loader = self._ensure_graph(state)
        if loader is None:
            return
        if not self._sync_graph(state, self._findings()):
            return
        if self._graph_unavailable:
            return
        needs_snapshot = (
            not self.graph_snapshot_path.exists()
            or int(loader.graph.graph_version)
            != self._graph_last_snapshot_version
            or self._graph_last_snapshot_version < 0
            or loader.snapshot_status in ("missing", "fallback")
        )
        if needs_snapshot:
            self._snapshot_graph(
                state, phase=self._graph_current_phase(state)
            )
        try:
            exported = loader.export(self.graph_export_path)
        except (GraphError, OSError) as exc:
            self._record_graph_degraded(
                state,
                "graph_export_failed",
                f"asset graph export failed: {type(exc).__name__}: {exc}",
                impact_class="confidentiality",
            )
            return
        metadata = self._update_graph_metadata(state)
        export_meta = metadata.get("export")
        if not isinstance(export_meta, dict):
            export_meta = {}
            metadata["export"] = export_meta
        export_meta.update(
            {
                "path": str(exported.get("path", self.graph_export_path)),
                "status": "written",
                "format": str(exported.get("format", "canonical-json")),
                "graph_version": int(exported.get("graph_version", 0)),
                "nodes": int(exported.get("nodes", 0)),
                "edges": int(exported.get("edges", 0)),
                "written_at": _utc_now(),
            }
        )

    def _open_or_create_session(
        self,
        base_out: Path,
        *,
        fresh: bool,
        resume: bool,
        session_name: Optional[str],
        session_id: Optional[str],
    ) -> SessionRecord:
        if not fresh and resume:
            manifest = base_out / SESSION_FILENAME
            if manifest.exists():
                try:
                    record = self.session_store.load(manifest)
                    record.workspace = str(base_out)
                    record.target = self.target
                    record.goal = self.goal
                    self.session_store.save(record)
                    self.session_store.register(record)
                    return record
                except Exception:
                    pass
            legacy_state = base_out / "mission" / "state.json"
            if legacy_state.exists():
                record = self.session_store.create(
                    self.target,
                    self.goal,
                    workspace=base_out,
                    session_id=session_id,
                    name=session_name,
                    resume=True,
                )
                self.session_store.register(record)
                return record
        record = self.session_store.create(
            self.target,
            self.goal,
            session_id=session_id,
            name=session_name,
            resume=False,
        )
        self.session_store.register(record)
        return record

    def _findings(self) -> List[Dict[str, Any]]:
        if hasattr(self.executor, "findings"):
            return self.executor.findings()
        dirs = [self.out_dir / PHASE_DIRECTORIES[phase] for phase in (1, 2, 3, 4)]
        return FindingsStore.merge_dirs(
            dirs,
            engagement_mode=self.engagement_mode,
            context=self.context,
        )

    def _rebuild_registry(self) -> None:
        specs = self.skill_pack_registry.actions_for(self.skill_packs)
        self._pack_actions = {spec.action_id: spec for spec in specs}
        self.registry = ActionRegistry(
            self.base_registry.all() + list(self._pack_actions.values())
        )

    def _apply_skill_packs(self, pack_ids: Iterable[str]) -> None:
        self.skill_packs = self.skill_pack_registry.resolve(pack_ids)
        self._rebuild_registry()
        self.cards = tuple(
            self.skill_pack_registry.cards_for(self.skill_packs)
        )
        if not self._planner_provided:
            self.planner = Planner(self.registry, cards=self.cards)
        if hasattr(self.executor, "set_registry"):
            self.executor.set_registry(self.registry)
        self._refresh_technique_actions()

    def _refresh_technique_actions(self) -> None:
        if not hasattr(self.executor, "set_technique_actions"):
            return
        if not self._pack_actions:
            self.executor.set_technique_actions(())
            return
        actionable = set()
        if self.coverage is not None:
            for entry in self.coverage.entries.values():
                if (
                    entry.action_id in self._pack_actions
                    and entry.status not in ("not_applicable", "blocked")
                ):
                    actionable.add(entry.action_id)
        else:
            actionable = set(self._pack_actions)
        self.executor.set_technique_actions(actionable)

    def _apply_engagement_mode(
        self,
        engagement_mode: Optional[str],
        state: Optional[MissionState] = None,
    ) -> None:
        normalized = normalize_engagement_mode(engagement_mode)
        self.engagement_mode = normalized
        if state is not None:
            state.engagement_mode = normalized
        setter = getattr(self.executor, "set_engagement_mode", None)
        if callable(setter):
            setter(normalized)
        metadata_setter = getattr(self.context, "set_execution_metadata", None)
        if callable(metadata_setter):
            metadata_setter(engagement_mode=str(normalized or ""))

    def _validate_state_engagement_mode(
        self, state: MissionState
    ) -> Optional[str]:
        persisted = normalize_engagement_mode(state.engagement_mode)
        requested = self._requested_engagement_mode
        if (
            requested is not None
            and persisted is not None
            and requested != persisted
        ):
            raise ValueError(
                "engagement_mode conflict: persisted mission state uses "
                f"{persisted!r} but the requested mode is {requested!r}; "
                "refusing to overwrite it"
            )
        return persisted if persisted is not None else requested

    def _restore_state_engagement_mode(self, state: MissionState) -> None:
        resolved = self._validate_state_engagement_mode(state)
        self._apply_engagement_mode(resolved, state)

    def _execution_metadata_fields(self) -> Dict[str, Any]:
        selection = self.execution_selection
        return {
            "execution_profile": selection.selected_profile,
            "execution_backend": selection.backend_name,
            "execution_assurance": selection.assurance,
            "execution_reason": selection.reason,
            "execution_sandboxed": selection.sandboxed,
        }

    def _apply_execution_selection(
        self, state: Optional[MissionState] = None
    ) -> None:
        if state is not None:
            state.metadata["execution"] = self.execution_selection.to_dict()
        metadata_setter = getattr(self.context, "set_execution_metadata", None)
        if callable(metadata_setter):
            metadata_setter(**self._execution_metadata_fields())

    def _validate_state_execution_selection(
        self, state: MissionState
    ) -> None:
        if not isinstance(state.metadata, dict):
            state.metadata = {}
        if "execution" not in state.metadata:
            state.metadata["execution"] = self.execution_selection.to_dict()
            return
        raw = state.metadata.get("execution")
        if not isinstance(raw, dict) or not raw:
            raise ValueError(
                "execution_profile conflict: persisted mission state has an "
                "invalid execution selection"
            )
        persisted_selected = str(raw.get("selected_profile") or "")
        persisted_requested = str(raw.get("requested_profile") or "")
        persisted_backend = str(raw.get("backend_name") or "")
        persisted_assurance = str(raw.get("assurance") or "")
        current = self.execution_selection
        if not persisted_selected or not persisted_backend:
            raise ValueError(
                "execution_profile conflict: persisted mission state has an "
                "incomplete execution selection"
            )
        if (
            persisted_selected != current.selected_profile
            or persisted_requested != current.requested_profile
            or persisted_backend != current.backend_name
            or persisted_assurance != current.assurance
        ):
            raise ValueError(
                "execution_profile conflict: persisted mission state selected "
                f"{persisted_selected!r} via {persisted_backend!r} with assurance "
                f"{persisted_assurance!r} (requested {persisted_requested!r}), "
                f"but current selection is {current.selected_profile!r} via "
                f"{current.backend_name!r} with assurance {current.assurance!r} "
                f"(requested {current.requested_profile!r}); refusing silent fallback"
            )

    def _load_state(self) -> MissionState:
        if not self.fresh and self.resume and self.state_path.exists():
            loaded = None
            state = None
            try:
                state = MissionState.load(self.state_path)
            except CompensationError:
                raise
            except Exception:
                state = None
            if (
                state is not None
                and state.target == self.target
                and state.goal == self.goal
            ):
                self._validate_state_engagement_mode(state)
                self._validate_state_execution_selection(state)
                try:
                    state.session_id = self.session.session_id
                    state.out_dir = str(self.out_dir)
                    if state.target_profile:
                        self.profile = TargetProfile.from_dict(state.target_profile)
                    if state.coverage:
                        self.coverage = CoverageMatrix.from_dict(state.coverage)
                    if self._skill_packs_explicit:
                        state.skill_packs = list(self.skill_packs)
                    elif state.skill_packs:
                        try:
                            self._apply_skill_packs(state.skill_packs)
                        except ValueError:
                            state.skill_packs = list(self.skill_packs)
                    else:
                        state.skill_packs = list(self.skill_packs)
                    loaded = state
                except CompensationError:
                    raise
                except Exception:
                    loaded = None
            if loaded is not None:
                self._restore_state_engagement_mode(loaded)
                self._apply_execution_selection(loaded)
                return loaded
        verified = getattr(self.gate, "mandate", None) if self.gate is not None else None
        state = MissionState(
            mission_id=(
                str(getattr(verified, "mission_id", "") or "")
                or uuid.uuid4().hex
            ),
            target=self.target,
            goal=self.goal,
            out_dir=str(self.out_dir),
            session_id=self.session.session_id,
            branch_id=self.branch_id,
            max_iterations=self.max_iterations,
            stop_after_no_new=self.stop_after_no_new,
            budget_seconds=self.budget_seconds,
            safe_mode=self.safe_mode,
            no_exploit=self.no_exploit,
            engagement_mode=self.engagement_mode,
            skill_packs=list(self.skill_packs),
        )
        self._apply_engagement_mode(self.engagement_mode, state)
        self._sync_mandate_state(state)
        self._apply_execution_selection(state)
        return state

    def _ensure_session_scope(self, state: MissionState) -> None:
        if not state.scope_context or self.scope or self.excluded or self.ports:
            ports = list(self.ports)
            if self.target_port:
                ports.append(self.target_port)
            resolver = self.scope_resolver or getattr(
                self.gate, "scope_resolver", None
            )
            scope_ctx = ScopeContext.build(
                self.target,
                scope=self.scope or None,
                excluded=self.excluded or None,
                ports=ports or None,
                super_audit=self.super_audit,
                resolver=resolver,
            )
            state.scope_context = scope_ctx.to_dict()
        else:
            scope_ctx = ScopeContext.from_dict(state.scope_context)
        self.context.scope = list(scope_ctx.scope)
        self.context.excluded = list(scope_ctx.excluded)
        self.context.scope_context = scope_ctx
        state.session_id = self.session.session_id
        state.out_dir = str(self.out_dir)
        if self.gate is not None:
            self.gate.scope_context = scope_ctx
            self.gate.mission_id = state.mission_id
            audit = getattr(self.gate, "audit", None)
            if audit is not None and hasattr(audit, "mission_id"):
                audit.mission_id = state.mission_id
            self.gate.mandate_id = state.mandate_id
            self.gate.session_id = self.session.session_id
            if state.branch_id:
                self.gate.branch_id = state.branch_id
            self.branch_id = str(self.gate.branch_id or self.branch_id or "main")
            self.gate.refresh_mandate()
            self._sync_mandate_state(state)
            self.gate.set_human_authorization(state.human_authorization)
            for raw in state.human_authorizations:
                if not isinstance(raw, dict):
                    continue
                authorization = raw.get("authorization")
                if isinstance(authorization, dict):
                    self.gate.register_human_authorization(authorization)
                elif raw.get("approval_id"):
                    self.gate.activate_approval(str(raw.get("approval_id")))
        self.session_store.update_from_state(self.session, state)
        self.session_store.register(self.session)

    def _write_execution(self, state: MissionState) -> None:
        payload = {
            "version": 1,
            "session_id": state.session_id or self.session.session_id,
            "mission_id": state.mission_id,
            "target": state.target,
            "goal": state.goal,
            "status": state.status,
            "stop_reason": state.stop_reason,
            "iteration": state.iteration,
            "started_at": state.started_at,
            "updated_at": state.updated_at,
            "finished_at": state.finished_at,
            "scope": dict(state.scope_context),
            "mandate_id": state.mandate_id,
            "mandate_nonce": state.mandate_nonce,
            "mandate_status": state.mandate_status,
            "mandate_expires_at": state.mandate_expires_at,
            "scope_version": int(state.scope_version),
            "scope_version_hash": state.scope_version_hash,
            "human_authorization": state.human_authorization,
            "human_authorizations": list(state.human_authorizations),
            "completed_actions": list(state.completed_actions),
            "findings_count": state.findings_count,
            "finding_keys": list(state.finding_keys),
            "target_profile": dict(state.target_profile),
            "coverage": dict(state.coverage),
            "calibration": dict(state.calibration),
            "skill_packs": list(state.skill_packs),
            "pending_approval_id": state.pending_approval_id,
            "pending_action": state.pending_action,
            "branch_id": state.branch_id,
            "branch_state": state.branch_state,
            "circuit_breaker": dict(state.circuit_breaker),
            "suspension": (
                dict(state.suspension) if state.suspension is not None else None
            ),
            "graph": dict(state.metadata.get("graph", {}) or {}),
        }
        self.mission_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.execution_path.with_name(self.execution_path.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str))
        os.replace(tmp, self.execution_path)

    def _write_profile_artifacts(self, state: MissionState) -> None:
        payloads = (
            (self.profile_path, state.target_profile),
            (self.coverage_path, state.coverage),
        )
        for path, payload in payloads:
            if not payload:
                continue
            text = json.dumps(payload, indent=2, sort_keys=True, default=str)
            if path.exists():
                try:
                    if path.read_text() == text:
                        continue
                except OSError:
                    pass
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(text)
            os.replace(tmp, path)

    def _save_state(self, state: MissionState) -> None:
        state.session_id = self.session.session_id
        state.out_dir = str(self.out_dir)
        self._sync_scope_version_state(state)
        gate_scope = (
            getattr(self.gate, "scope_context", None)
            if self.gate is not None
            else None
        )
        if isinstance(gate_scope, ScopeContext):
            state.scope_context = gate_scope.to_dict()
        state.save(self.state_path)
        self._write_execution(state)
        self._write_profile_artifacts(state)
        try:
            self.session_store.update_from_state(self.session, state)
            self.session_store.register(self.session)
        except Exception as exc:
            print(f"  [MISSION] session update failed: {type(exc).__name__}: {exc}")

    def _open_journal(self, state: MissionState) -> bool:
        try:
            journal = ActionJournal(
                self.journal_path,
                mission_id=state.mission_id,
            )
            journal.replay()
            pending = journal.pending_decisions
            if pending:
                for event in pending:
                    journal.record_settlement(
                        decision_event_id=str(event.get("event_id", "")),
                        action_id=str(event.get("action_id", "")),
                        decision=str(event.get("decision", "")),
                        tier=str(event.get("tier", "")),
                        target=str(event.get("target", "")),
                        status=SUSPENDED,
                        details={
                            "reason_code": "interrupted_decision",
                            "recovered_on_startup": True,
                        },
                    )
                state.status = "halted"
                state.safe_mode = True
                state.stop_reason = (
                    f"{len(pending)} interrupted action decision(s) recovered "
                    "as Suspended; operator review required"
                )
                state.error = state.stop_reason
                state.operator_notices.append(
                    {
                        "action_id": str(pending[0].get("action_id", "")),
                        "mode": "safe",
                        "impact_class": "",
                        "notice": state.stop_reason,
                    }
                )
                self._save_state(state)
                print(f"  [JOURNAL] {state.stop_reason}")
            self.journal = journal
            if hasattr(self.executor, "set_journal"):
                self.executor.set_journal(journal)
            return not pending
        except Exception as exc:
            state.status = "halted"
            state.safe_mode = True
            state.error = (
                "action journal integrity error: "
                f"{type(exc).__name__}: {exc}"
            )
            state.stop_reason = state.error
            state.operator_notices.append(
                {
                    "action_id": "",
                    "mode": "safe",
                    "impact_class": "",
                    "notice": (
                        "Action journal integrity error; mission is read-only. "
                        "Inspect mission/actions.jsonl before resuming."
                    ),
                }
            )
            self._save_state(state)
            print(f"  [JOURNAL] {state.error}")
            return False

    def _ensure_trace(self, state: MissionState) -> Optional[MissionTrace]:
        if self.trace is not None:
            return self.trace
        try:
            self.trace = MissionTrace(
                self.trace_path,
                target=state.target,
                goal=state.goal,
                mission_id=state.mission_id,
                session_id=state.session_id,
                skill_packs=state.skill_packs,
                actions=[spec.action_id for spec in self.registry.all()],
                retention_config=self.retention_config,
                retention_path=self.mission_dir / "retention.jsonl",
            )
        except Exception as exc:
            print(f"  [TRACE] disabled: {type(exc).__name__}: {exc}")
            return None
        return self.trace

    def _trace_decision(
        self,
        state: MissionState,
        findings: List[Dict[str, Any]],
        action: ActionSpec,
        iteration: int,
        plan: Any = None,
    ) -> None:
        trace = self._ensure_trace(state)
        if trace is None:
            return
        try:
            trace.decision(
                iteration=iteration,
                state=state,
                findings=findings,
                action=action,
                plan=plan,
            )
        except Exception as exc:
            print(f"  [TRACE] decision write failed: {type(exc).__name__}: {exc}")

    def _trace_result(
        self,
        state: MissionState,
        result: ActionResult,
        iteration: int,
    ) -> None:
        trace = self._ensure_trace(state)
        if trace is None:
            return
        try:
            trace.result(iteration=iteration, result=result, state=state)
        except Exception as exc:
            print(f"  [TRACE] result write failed: {type(exc).__name__}: {exc}")

    @staticmethod
    def _authorization_id(payload: Any) -> str:
        if not isinstance(payload, dict):
            return ""
        return str(
            payload.get("approval_id")
            or (payload.get("authorization") or {}).get("approval_id")
            or ""
        )

    def _remember_authorization(
        self,
        state: MissionState,
        payload: Optional[Dict[str, Any]],
        source: str,
    ) -> None:
        if not isinstance(payload, dict):
            return
        approval_id = self._authorization_id(payload)
        if approval_id and any(
            self._authorization_id(item) == approval_id
            for item in state.human_authorizations
        ):
            return
        entry = dict(payload)
        entry.setdefault("recorded_at", _utc_now())
        entry.setdefault("recorded_source", source)
        state.human_authorizations.append(entry)

    def _apply_action_approvals(self, state: MissionState) -> None:
        if self.gate is None:
            self._save_state(state)
            return
        applied = set()
        for raw in state.human_authorizations:
            if not isinstance(raw, dict):
                continue
            authorization = raw.get("authorization")
            if isinstance(authorization, dict):
                self.gate.register_human_authorization(authorization)
        for action in self.approve_actions:
            key = (action, str(self.target).lower())
            if key in applied:
                continue
            if self.gate.human_covers(action, self.target, self.goal):
                applied.add(key)
                continue
            try:
                approval = self.gate.approve_action(
                    action,
                    self.target,
                    source="cli",
                    reason="approved via --approve-action",
                    goal=self.goal,
                    mission_id=state.mission_id,
                )
            except ApprovalIntegrityError:
                raise
            except (ApprovalError, ValueError, TypeError) as exc:
                print(f"  [MISSION] --approve-action ignored for {action}: {exc}")
                continue
            self.gate.activate_approval(str(approval.get("approval_id", "")))
            self._remember_authorization(state, approval, "cli")
            applied.add(key)
            print(f"  [MISSION] action {action} pre-approved by operator")
        self._save_state(state)

    def _run_calibration(self, state: MissionState) -> None:
        existing = dict(state.calibration or {})
        stored_valid = False
        result: Optional[CalibrationResult] = None
        if existing:
            try:
                result = CalibrationResult.from_dict(existing)
                stored_valid = True
            except Exception:
                result = None
        if result is None and self.calibrator is not None:
            try:
                runner = getattr(self.calibrator, "run", None)
                raw = runner() if callable(runner) else self.calibrator()
                result = (
                    raw
                    if isinstance(raw, CalibrationResult)
                    else CalibrationResult.from_dict(raw)
                )
            except Exception as exc:
                result = CalibrationResult.fallback_result(
                    reason=f"calibration error: {type(exc).__name__}"
                )
        if result is None:
            result = CalibrationResult.fallback_result(
                reason=(
                    "invalid calibration state"
                    if existing
                    else "calibration unavailable"
                )
            )
        if self.gate is not None:
            status = self.gate.apply_calibration(result)
            fallback = bool(status.get("fallback"))
            reason = str(status.get("reason", ""))
        else:
            fallback = bool(result.fallback)
            reason = result.reason
        if not stored_valid:
            state.calibration = result.to_dict()
            if fallback:
                notice = (
                    "Stored baseline calibration was invalid; "
                    if existing
                    else ""
                )
                notice += (
                    "fallback 1 request/second, concurrency 1 applied"
                    + (f": {reason}" if reason else "")
                )
                state.operator_notices.append(
                    {
                        "action_id": "calibration.baseline",
                        "mode": "degraded",
                        "impact_class": "",
                        "notice": notice,
                    }
                )
            self._save_state(state)
        print(
            f"  [CALIBRATION] {result.state}: samples={len(result.samples)} "
            f"fallback={fallback} elapsed={result.elapsed_seconds:.2f}s"
            + (f" ({reason})" if reason else "")
        )

    def _record_mandate_invalidation(self, state: MissionState) -> None:
        fingerprint = "|".join(
            (
                str(state.mandate_id or ""),
                str(state.mandate_nonce or ""),
                str(state.mandate_expires_at or ""),
                str(state.mandate_status or ""),
            )
        )
        if self._last_mandate_fingerprint is None:
            self._last_mandate_fingerprint = fingerprint
            return
        if fingerprint == self._last_mandate_fingerprint:
            return
        if self.gate is not None:
            invalidate = getattr(self.gate, "invalidate_mandate", None)
            if callable(invalidate):
                invalidate("mandate_changed")
        clear = getattr(self.context, "clear_authorization_cache", None)
        if callable(clear):
            clear()
        invalidation = {
            "kind": "mandate_changed",
            "at": _utc_now(),
        }
        state.metadata["invalidation"] = invalidation
        if state.metadata.get("graph") is not None:
            self._graph_metadata(state)["last_invalidation"] = invalidation
        self._last_mandate_fingerprint = fingerprint

    def _sync_mandate_state(self, state: MissionState) -> None:
        if self.gate is None:
            state.mandate_id = ""
            state.mandate_nonce = ""
            state.mandate_expires_at = ""
            state.mandate_status = "disabled"
            self._record_mandate_invalidation(state)
            return
        if getattr(self.gate, "gate_absent", False):
            state.mandate_id = ""
            state.mandate_nonce = ""
            state.mandate_expires_at = ""
            state.mandate_status = "absent"
            self._record_mandate_invalidation(state)
            return
        mandate = getattr(self.gate, "mandate", None)
        if mandate is not None:
            state.mandate_id = str(getattr(mandate, "mandate_id", "") or "")
            state.mandate_nonce = str(getattr(mandate, "nonce", "") or "")
            state.mandate_expires_at = str(getattr(mandate, "expires_at", "") or "")
        else:
            state.mandate_nonce = ""
            state.mandate_expires_at = ""
        state.mandate_status = str(
            getattr(self.gate, "mandate_status", "awaiting_mandate")
        )
        self._record_mandate_invalidation(state)

    def _sync_scope_version_state(self, state: MissionState) -> None:
        store = getattr(self, "scope_version_store", None)
        if store is None:
            return
        try:
            if not store.initialized:
                return
            version = store.current_version()
        except Exception:
            return
        state.scope_version = int(version.version)
        state.scope_version_hash = str(version.content_hash)

    def _halt_scope_integrity(self, state: MissionState, message: str) -> None:
        text = str(message) or "scope version state is unavailable"
        if "Integrity-Error" not in text:
            text = f"Integrity-Error: {text}"
        state.status = "halted"
        state.branch_state = "integrity_error"
        state.safe_mode = True
        state.stop_reason = text
        state.error = text
        if not state.operator_notices or state.operator_notices[-1].get(
            "notice"
        ) != text:
            state.operator_notices.append(
                {
                    "action_id": state.branch_id,
                    "mode": "safe",
                    "impact_class": "integrity",
                    "notice": text,
                    "reason_code": "scope_integrity_error",
                }
            )
        self._record_safety_downgrade(
            state, "integrity_error", text, action=state.branch_id
        )
        self._emit_mission_notification(
            state,
            event_type="integrity",
            severity="critical",
            dedupe_key=f"scope-integrity:{state.branch_id}:{text}",
            message=text,
            action_id=state.branch_id,
            reason_code="scope_integrity_error",
            details={"event": "scope_integrity_error"},
        )
        self._save_state(state)
        print(f"  [MISSION] {text}")

    def _ensure_scope_version_store(self, state: MissionState) -> bool:
        store = getattr(self, "scope_version_store", None)
        if store is None or self.gate is None:
            return True
        mandate = getattr(self.gate, "mandate", None)
        if mandate is None:
            return True
        try:
            if not store.initialized:
                clock = getattr(self.gate, "clock", None)
                now = clock() if callable(clock) else None
                expected_branch = str(
                    state.branch_id or self.branch_id or "main"
                ).strip() or "main"
                store.initialize(
                    mandate,
                    now=now,
                    mission_id=str(state.mission_id or ""),
                    branch_id=expected_branch,
                    policy=self.scope_policy,
                )
            version = store.current_version()
            if str(version.mission_id) != str(state.mission_id):
                raise ScopeIntegrityError(
                    "active scope version mission_id does not match mission state"
                )
            expected_branch = str(
                state.branch_id or self.branch_id or "main"
            ).strip() or "main"
            if str(version.branch_id) != expected_branch:
                raise ScopeIntegrityError(
                    "active scope version branch_id does not match mission branch"
                )
            baseline = store.initial_mandate
            if baseline is not None and str(baseline.mission_id) != str(
                state.mission_id
            ):
                raise ScopeIntegrityError(
                    "scope history mission does not match mission state"
                )
            self.gate.scope_version_store = store
            self.gate.scope_store = store
            if self.scope_policy is not None:
                self.gate.scope_policy = copy.deepcopy(self.scope_policy)
            self._sync_scope_version_state(state)
            return True
        except Exception as exc:
            self._halt_scope_integrity(state, str(exc) or type(exc).__name__)
            return False

    def _ensure_mandate(self, state: MissionState) -> bool:
        if self.gate is None:
            self._sync_mandate_state(state)
            return True
        if getattr(self.gate, "gate_absent", False):
            self._sync_mandate_state(state)
            return True
        self.gate.refresh_mandate()
        self._sync_mandate_state(state)
        if self.gate.mandate is not None:
            if not state.mandate_id:
                state.mandate_id = str(self.gate.mandate.mandate_id)
            if not self._ensure_scope_version_store(state):
                return False
            return True
        error = getattr(self.gate, "mandate_error", None)
        status = "awaiting_mandate"
        if error is not None and not isinstance(error, MandateMissing):
            status = "mandate_invalid"
        state.status = status
        if isinstance(error, MandateMissing):
            state.stop_reason = (
                "awaiting_mandate: mandate is missing; run: "
                "pentx mandate create --interactive"
            )
        elif error is not None:
            state.stop_reason = f"{status}: {error}"
        else:
            state.stop_reason = "awaiting_mandate: mandate is not configured"
        state.error = state.stop_reason
        self._save_state(state)
        print(f"  [MISSION] {state.stop_reason}")
        return False

    def _ensure_plan_approval(self, state: MissionState) -> bool:
        if self.gate is None:
            return True
        if not self._ensure_mandate(state):
            return False
        if self.gate.refresh_human_authorization(target=self.target, goal=self.goal):
            authorization = self.gate.human_authorization
            if authorization is not None:
                state.human_authorization = authorization.to_dict()
                self._remember_authorization(
                    state,
                    {
                        "approval_id": authorization.approval_id,
                        "authorization": authorization.to_dict(),
                    },
                    "restored",
                )
            return True
        if hasattr(self.gate, "_autonomy_resolution"):
            resolution = self.gate._autonomy_resolution()
            effective_mode = str(resolution.get("value", "co_pilot"))
            warning = str(resolution.get("warning", "") or "")
        else:
            effective_mode = (
                "auto_pilot" if self.autonomy == "auto_pilot" else "co_pilot"
            )
            warning = ""
        if effective_mode == "auto_pilot":
            print(
                "  [MISSION] mode=auto_pilot confirmed by operator; "
                "running without a plan approval"
            )
            return True
        if warning:
            print(f"  [MISSION] {warning}")
        if self.autonomy == "auto_pilot" and not warning:
            print(
                "  [MISSION] Auto-Pilot requires a confirmed operator switch; "
                "Co-Pilot retained"
            )
        if self.approve_plan is True:
            payload = self.gate.approve_plan(
                self.target,
                self.goal,
                source="cli",
                reason="approved via --approve-plan",
                mission_id=state.mission_id,
            )
            authorization = payload.get("authorization")
            if isinstance(authorization, dict):
                state.human_authorization = authorization
            self._remember_authorization(state, payload, "cli")
            self._save_state(state)
            print(
                f"  [MISSION] plan approved by human "
                f"({payload.get('approval_id', '')})"
            )
            return True

        decision = self.gate.request_plan_approval(
            self.target,
            self.goal,
            interactive=self.interactive,
        )
        if decision.allowed:
            authorization = decision.authorization or self.gate.human_authorization
            if authorization is not None:
                state.human_authorization = authorization.to_dict()
                self._remember_authorization(
                    state,
                    {
                        "approval_id": authorization.approval_id,
                        "authorization": authorization.to_dict(),
                    },
                    "interactive",
                )
            self._save_state(state)
            print("  [MISSION] plan approved by human; all actions are authorized")
            return True
        if decision.status == GateStatus.APPROVAL_REQUIRED:
            state.status = "awaiting_approval"
            state.pending_approval_id = str(decision.approval_id or "")
            state.pending_action = "plan"
            state.stop_reason = "; ".join(decision.reasons) or "plan approval required"
            self._save_state(state)
            notice = getattr(decision, "operator_notice", None)
            if notice:
                print(notice)
            else:
                print(f"  [MISSION] {state.stop_reason}")
            if self.wait_approval:
                outcome = self._wait_for_approval(state)
                if outcome == "approved":
                    return True
            return False
        state.status = "halted"
        state.stop_reason = "; ".join(decision.reasons) or decision.status.value
        self._save_state(state)
        print(f"  [MISSION] plan denied by human: {state.stop_reason}")
        return False

    def _live_hosts(self) -> List[str]:
        path = self.out_dir / "phase1-recon" / "live.txt"
        if not path.exists():
            return []
        try:
            return [
                line.strip()
                for line in path.read_text().splitlines()
                if line.strip()
            ]
        except OSError:
            return []

    def _observe(self, state: MissionState) -> List[Dict[str, Any]]:
        findings = self._findings()
        keys = sorted(
            str(item.get("key", ""))
            for item in findings
            if item.get("key")
        )
        state.findings_count = len(findings)
        state.finding_keys = keys
        state.findings_hash = _findings_hash(findings)
        profile = TargetProfile.infer(
            self.target,
            findings,
            scope_context=state.scope_context,
            live_hosts=self._live_hosts(),
        )
        state.target_profile = profile.to_dict()
        self.profile = profile
        self._propose_mandate_amendments(state, findings)
        self._sync_coverage(state)
        self._sync_scope_invalidation(state)
        if not self._graph_unavailable:
            self._sync_graph(state, findings)
        self._save_state(state)
        return findings

    def _propose_mandate_amendments(
        self,
        state: MissionState,
        findings: List[Dict[str, Any]],
    ) -> None:
        """Suggest or auto-apply mandate amendments for discovered hosts."""

        gate = self.gate
        if gate is None or getattr(gate, "mandate", None) is None:
            return
        source = getattr(gate, "_mandate_source_path", None)
        if source is None:
            return
        from mandate import load_mandate
        from mandate_evolution import (
            AmendmentStore,
            apply_amendment,
            authorize_amendment,
            auto_approval_decision,
            propose_from_discovery,
        )

        mandate_path = Path(source)
        try:
            raw = load_mandate(mandate_path)
            observations: List[Dict[str, Any]] = []
            for finding in findings or []:
                host = str(finding.get("host") or "").strip()
                if not host:
                    continue
                observations.append(
                    {
                        "host": host,
                        "justification": (
                            f"Discovered host {host} while pursuing the "
                            "authorized mission objective."
                        ),
                        "evidence": {
                            "source": "findings",
                            "finding_key": str(finding.get("key", "")),
                        },
                    }
                )
            profile = state.target_profile or {}
            for host in profile.get("live_hosts", []) or []:
                host_text = str(host or "").strip()
                if not host_text:
                    continue
                observations.append(
                    {
                        "host": host_text,
                        "justification": (
                            f"Live host {host_text} discovered during recon "
                            "cartography."
                        ),
                        "evidence": {"source": "live_hosts"},
                    }
                )
            if not observations:
                return
            proposals = propose_from_discovery(
                raw,
                observations,
                max_proposals=5,
                source="mission discovery",
            )
            if not proposals:
                return
            store = AmendmentStore(mandate_path=mandate_path)
            existing = store.load()
            active_targets = {
                str(item.get("target", ""))
                for item in existing
                if item.get("status") in ("proposed", "approved")
            }
            material = getattr(gate, "_mandate_key", None)
            key_path = getattr(gate, "_mandate_key_path", None)
            for proposal in proposals:
                target = str(proposal.get("target", ""))
                if target in active_targets:
                    continue
                auto_ok, reason = auto_approval_decision(raw, proposal)
                if auto_ok:
                    approved = authorize_amendment(
                        raw,
                        proposal,
                        decided_by="auto",
                        reason=reason,
                    )
                    signed = apply_amendment(
                        raw,
                        approved,
                        key=material,
                        key_path=None if material is not None else key_path,
                        persist_path=mandate_path,
                    )
                    applied = signed["amendments"][-1]
                    store.add(applied)
                    raw = signed
                    active_targets.add(target)
                    state.operator_notices.append(
                        {
                            "action_id": "mandate.amend",
                            "mode": "auto_pilot",
                            "impact_class": "scope",
                            "notice": (
                                f"Mandate amendment {applied['amendment_id']} "
                                f"auto-applied: added {target} ({reason})"
                            ),
                        }
                    )
                    gate.refresh_mandate()
                    if gate.mandate is not None:
                        self._sync_mandate_state(state)
                else:
                    store.add(proposal)
                    active_targets.add(target)
                    state.operator_notices.append(
                        {
                            "action_id": "mandate.amend",
                            "mode": "co_pilot",
                            "impact_class": "scope",
                            "notice": (
                                f"Mandate amendment {proposal['amendment_id']} "
                                f"proposed: add {target}. Approve with: "
                                f"pentx mandate approve {proposal['amendment_id']}"
                            ),
                        }
                    )
        except (MandateError, OSError, ValueError) as exc:
            state.operator_notices.append(
                {
                    "action_id": "mandate.amend",
                    "mode": "error",
                    "impact_class": "scope",
                    "notice": f"Mandate amendment proposal failed: {exc}",
                }
            )

    def _sync_coverage(self, state: MissionState) -> None:
        coverage = (
            CoverageMatrix.from_dict(state.coverage)
            if state.coverage
            else CoverageMatrix.from_cards(self.cards, self.profile)
        )
        coverage.ensure_cards(self.cards, self.profile)
        if not self.no_exploit:
            entry = coverage.entry_for_action("exploit.validate")
            if (
                entry is not None
                and entry.status == "not_applicable"
                and entry.reason == "no-exploit mission policy"
            ):
                coverage.mark(entry.technique_id, "uncovered", reason="")
        coverage.sync_state(state, self.cards, self.profile)
        if self.no_exploit:
            coverage.mark_action(
                "exploit.validate",
                "not_applicable",
                reason="no-exploit mission policy",
            )
        state.coverage = coverage.to_dict()
        self.coverage = coverage

    def _feedback(self, state: MissionState, result: ActionResult) -> None:
        state.iteration += 1
        state.pending_approval_id = ""
        state.pending_action = ""
        state.mark_completed(result.action_id)
        state.action_history.append(result.to_dict())
        self._sync_coverage(state)
        state.findings_count = result.findings_after
        if result.new_findings > 0:
            state.no_new_rounds = 0
        else:
            state.no_new_rounds += 1
        if result.status in ("error", "Compensation-Failed"):
            state.error = result.error or result.reason
        if result.status == "Compensation-Failed":
            message = (
                f"compensation failed for {result.action_id}: "
                f"{result.error or result.reason}"
            )
            self._emit_mission_notification(
                state,
                event_type="compensation_failure",
                severity="critical",
                dedupe_key=(
                    f"compensation:{result.action_id}:{state.iteration}"
                ),
                message=message,
                action_id=result.action_id,
                reason_code="compensation_failed",
                details={
                    "event": "compensation_failed",
                    "action_id": result.action_id,
                    "status": result.status,
                    "attempts": result.attempts,
                },
            )
        if result.resistance:
            observation = {
                "action_id": result.action_id,
                "status": result.status,
                "attempts": result.attempts,
                "signal": result.resistance,
            }
            detection = getattr(result, "detection", None)
            if detection:
                observation["detection"] = detection
                observation["graph_signal"] = {
                    "type": "budget_signal",
                    "payload": {
                        "action": detection.get("action", ""),
                        "target": state.target,
                        "mission_id": state.mission_id,
                        "schema_version": (detection.get("detection") or {}).get(
                            "schema_version", 1
                        ),
                        "policy_version": detection.get(
                            "detection_policy_version", ""
                        ),
                        "detection_score": detection.get("detection_score"),
                        "signals": detection.get("detection_signals", []),
                        "resistance": bool(detection.get("applied")),
                    },
                }
            state.resistance_observations.append(observation)
        if result.directive:
            state.adaptive_profile[result.action_id] = result.directive
        notice = getattr(result.decision, "operator_notice", None)
        if notice:
            state.operator_notices.append(
                {
                    "action_id": result.action_id,
                    "mode": result.mode,
                    "impact_class": result.impact_class,
                    "notice": notice,
                }
            )
        self._sync_circuit_state(state)
        if not self._graph_unavailable:
            self._sync_graph(state, self._findings())
            if not self._graph_unavailable:
                phase = self._graph_action_phase(result.action_id)
                loader = self.graph_loader
                if (
                    loader is not None
                    and loader.loaded
                    and phase > self._graph_last_snapshot_phase
                    and (
                        self._graph_last_snapshot_version < 0
                        or not self.graph_snapshot_path.exists()
                        or int(loader.graph.graph_version)
                        != self._graph_last_snapshot_version
                    )
                ):
                    self._snapshot_graph(state, phase=phase)
        self._save_state(state)
        self._trace_result(state, result, state.iteration)
        print(
            f"  [OODA {state.iteration}] {result.action_id}: {result.status} "
            f"(+{result.new_findings} finding(s), {result.duration_ms:.0f} ms)"
        )

    def _emit_mission_notification(
        self,
        state: MissionState,
        *,
        event_type: str,
        dedupe_key: str,
        message: str,
        severity: str = "warning",
        action_id: str = "",
        reason_code: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        try:
            notifications.emit_notification(
                self.mission_dir,
                mission_id=str(state.mission_id or ""),
                event_type=event_type,
                severity=severity,
                dedupe_key=dedupe_key,
                message=message,
                branch_id=str(state.branch_id or "main"),
                action_id=action_id,
                reason_code=reason_code,
                details=details,
                clock=self.gate.clock if self.gate is not None else None,
            )
        except Exception as exc:
            print(
                f"  [MISSION] notification write failed "
                f"({type(exc).__name__}: {exc})"
            )

    def _record_safety_downgrade(
        self,
        state: MissionState,
        reason_code: str,
        reason: str,
        *,
        action: str = "",
    ) -> None:
        try:
            store = autonomy_mode.ModeStore.for_mission_dir(
                self.mission_dir,
                mission_id=str(state.mission_id or ""),
                clock=self.gate.clock if self.gate is not None else None,
            )
            store.record_safety_downgrade(
                reason_code,
                reason,
                action=action or str(state.branch_id or ""),
            )
        except Exception as exc:
            print(
                f"  [MISSION] mode downgrade record failed "
                f"({type(exc).__name__}: {exc})"
            )

    def _sync_mode_notice(self, state: MissionState) -> None:
        if self.gate is None or not hasattr(self.gate, "_autonomy_resolution"):
            resolution: Dict[str, Any] = {}
        else:
            try:
                resolution = self.gate._autonomy_resolution()
            except Exception as exc:
                resolution = {
                    "warning": f"autonomy mode resolution failed: {exc}"
                }
        warning = str(resolution.get("warning", "") or "")
        if not warning:
            return
        if any(
            isinstance(notice, dict) and notice.get("notice") == warning
            for notice in state.operator_notices
        ):
            return
        state.operator_notices.append(
            {
                "action_id": "mode.resolve",
                "mode": str(
                    resolution.get("value", autonomy_mode.DEFAULT_MODE)
                ),
                "impact_class": "autonomy",
                "notice": warning,
                "reason_code": "autonomy_fallback",
            }
        )

    def _sync_circuit_state(self, state: MissionState) -> bool:
        if self.gate is None:
            state.branch_id = state.branch_id or self.branch_id
            return True
        snapshot = self.gate.circuit_breaker_status()
        state.circuit_breaker = dict(snapshot)
        if snapshot.get("branch_id"):
            state.branch_id = str(snapshot.get("branch_id"))
        breaker_state = str(snapshot.get("state", "closed") or "closed")
        if breaker_state == "integrity_error":
            state.branch_state = "integrity_error"
            message = str(
                snapshot.get("integrity_error")
                or "circuit breaker integrity error"
            )
            if "Integrity-Error" not in message:
                message = f"Integrity-Error: {message}"
            state.status = "halted"
            state.safe_mode = True
            state.stop_reason = message
            state.error = message
            if not state.operator_notices or state.operator_notices[-1].get(
                "notice"
            ) != message:
                state.operator_notices.append(
                    {
                        "action_id": state.branch_id,
                        "mode": "safe",
                        "impact_class": "integrity",
                        "notice": message,
                        "reason_code": "circuit_integrity_error",
                    }
                )
            self._record_safety_downgrade(
                state, "integrity_error", message, action=state.branch_id
            )
            self._emit_mission_notification(
                state,
                event_type="integrity",
                severity="critical",
                dedupe_key=(
                    f"integrity:{state.branch_id}:"
                    f"{snapshot.get('transition_seq', state.iteration)}:{message}"
                ),
                message=message,
                action_id=state.branch_id,
                reason_code="circuit_integrity_error",
                details={
                    "event": "circuit_integrity_error",
                    "state": breaker_state,
                    "transition_seq": snapshot.get("transition_seq"),
                },
            )
            return False
        if breaker_state not in (
            "closed",
            "open",
            "half_open",
            "suspended",
            "stopped",
        ):
            state.branch_state = "halted"
            message = f"Integrity-Error: unknown circuit breaker state {breaker_state}"
            state.status = "halted"
            state.safe_mode = True
            state.stop_reason = message
            state.error = message
            self._record_safety_downgrade(
                state, "integrity_error", message, action=state.branch_id
            )
            self._emit_mission_notification(
                state,
                event_type="integrity",
                severity="critical",
                dedupe_key=(
                    f"integrity:{state.branch_id}:{breaker_state}:{message}"
                ),
                message=message,
                action_id=state.branch_id,
                reason_code="circuit_integrity_error",
                details={"event": "unknown_breaker_state", "state": breaker_state},
            )
            return False
        state.branch_state = (
            "active" if breaker_state == "closed" else breaker_state
        )
        if breaker_state == "closed":
            state.suspension = None
            return True
        sequence = snapshot.get("transition_seq")
        existing = state.suspension if isinstance(state.suspension, dict) else {}
        changed = (
            existing.get("transition_seq") != sequence
            or existing.get("state") != breaker_state
        )
        suspension: Dict[str, Any] = {
            "state": breaker_state,
            "branch_id": state.branch_id,
            "reason_code": str(snapshot.get("reason_code", "") or ""),
            "reason": str(snapshot.get("reason", "") or ""),
            "budget_remaining": int(snapshot.get("budget_remaining", 0) or 0),
            "budget_ratio": float(snapshot.get("budget_ratio", 0.0) or 0.0),
            "budget_committed": int(snapshot.get("budget_committed", 0) or 0),
            "budget_limit": int(snapshot.get("budget_limit", 0) or 0),
            "cooldown_remaining_seconds": float(
                snapshot.get("cooldown_remaining_seconds", 0.0) or 0.0
            ),
            "cooldown_until": snapshot.get("cooldown_until"),
            "detection_score": float(snapshot.get("detection_score", 0.0) or 0.0),
            "detection_ceiling": float(
                snapshot.get("detection_ceiling", 0.0) or 0.0
            ),
            "probe_in_flight": bool(snapshot.get("probe_in_flight", False)),
            "operator_action_required": breaker_state in ("suspended", "stopped"),
            "replan_required": breaker_state in ("open", "half_open"),
            "scope": str(snapshot.get("scope", "") or ""),
            "suspended_at": (
                snapshot.get("suspended_at") or snapshot.get("opened_at")
            ),
            "action_required": str(snapshot.get("action_required", "") or ""),
            "transition_seq": sequence,
        }
        state.suspension = suspension
        if changed:
            reason = suspension["reason"] or breaker_state
            if breaker_state == "stopped":
                notice = f"branch stopped: {reason}"
                reason_code = "budget_exhausted"
            elif breaker_state == "suspended":
                notice = f"branch suspended: {reason}"
                reason_code = "branch_suspended"
            elif breaker_state == "half_open":
                notice = f"branch cooldown elapsed: {reason}"
                reason_code = "half_open"
            else:
                notice = f"branch circuit open: {reason}"
                reason_code = "circuit_open"
            state.operator_notices.append(
                {
                    "action_id": state.branch_id,
                    "mode": "co_pilot",
                    "impact_class": "budget",
                    "notice": notice,
                    "reason_code": reason_code,
                    "state": breaker_state,
                    "budget_remaining": suspension["budget_remaining"],
                    "suspension_reason_code": suspension["reason_code"],
                    "scope": suspension["scope"],
                    "suspended_at": suspension["suspended_at"],
                    "action_required": suspension["action_required"],
                }
            )
            cause = str(suspension["reason_code"] or "").lower()
            cause_text = str(suspension["reason"] or "").lower()
            if "compensation" in cause or "compensation" in cause_text:
                event_type = "compensation_failure"
                severity = "critical"
            elif breaker_state == "stopped":
                event_type = "budget_exhausted"
                severity = "critical"
            else:
                event_type = "suspension"
                severity = "warning"
            self._record_safety_downgrade(
                state,
                suspension["reason_code"] or reason_code,
                notice,
                action=state.branch_id,
            )
            self._emit_mission_notification(
                state,
                event_type=event_type,
                severity=severity,
                dedupe_key=(
                    f"breaker:{state.branch_id}:{sequence}:"
                    f"{breaker_state}:{suspension['reason_code']}"
                ),
                message=notice,
                action_id=state.branch_id,
                reason_code=suspension["reason_code"] or reason_code,
                details={
                    "event": "circuit_transition",
                    "state": breaker_state,
                    "transition_seq": sequence,
                    "budget_remaining": suspension["budget_remaining"],
                    "budget_limit": suspension["budget_limit"],
                    "scope": suspension["scope"],
                    "action_required": suspension["action_required"],
                },
            )
        if breaker_state == "stopped":
            state.status = "budget_exhausted"
            state.stop_reason = (
                f"branch stopped: {suspension['reason']}"
                f" ({suspension['budget_remaining']} requests remaining)"
            )
            return False
        if breaker_state == "suspended":
            state.status = "suspended"
            state.stop_reason = (
                f"branch suspended: {suspension['reason']}"
                f" ({suspension['budget_remaining']} requests remaining)"
            )
            return False
        if breaker_state == "open":
            remaining = suspension["cooldown_remaining_seconds"]
            if remaining > 0.0:
                state.status = "suspended"
                state.stop_reason = (
                    f"branch circuit open: {suspension['reason']} "
                    f"({remaining:.3f}s cooldown remaining)"
                )
                return False
            return True
        return True

    def resume_branch(
        self,
        operator_id: str = "operator",
        reason: str = "operator_resume",
        *,
        state: Optional[MissionState] = None,
    ) -> MissionState:
        if self.gate is None:
            raise ValueError("branch resume requires a risk gate")
        if state is None:
            current = self._load_state()
            self._ensure_session_scope(current)
        else:
            current = state
            self._restore_state_engagement_mode(current)
            self._validate_state_execution_selection(current)
            self._apply_execution_selection(current)
        status = self.gate.resume_branch(
            operator_id=operator_id,
            reason=reason,
        )
        current.circuit_breaker = dict(status)
        current.branch_state = (
            "active"
            if str(status.get("state", "closed")) == "closed"
            else str(status.get("state", ""))
        )
        current.suspension = None
        current.pending_approval_id = ""
        current.pending_action = ""
        current.status = "running"
        current.stop_reason = ""
        current.error = None
        current.finished_at = None
        current.operator_notices.append(
            {
                "action_id": current.branch_id,
                "mode": "co_pilot",
                "impact_class": "budget",
                "notice": (
                    f"branch {current.branch_id} resumed by operator "
                    f"{operator_id}: {reason}"
                ),
                "reason_code": "operator_resumed",
            }
        )
        self._save_state(current)
        return current

    def _budget_exceeded(self) -> bool:
        if self._started_monotonic is None:
            return False
        return (time.monotonic() - self._started_monotonic) >= self.budget_seconds

    def _no_progress_exhausted(
        self,
        state: MissionState,
        findings: List[Dict[str, Any]],
    ) -> bool:
        if self.stop_after_no_new <= 0:
            return False
        if state.no_new_rounds < self.stop_after_no_new:
            return False
        return not self.planner.pending_core(
            state,
            findings,
            self.profile,
            self.coverage,
        )

    def _generate_report(self, state: MissionState) -> Optional[ActionResult]:
        if "report.generate" in state.completed_actions:
            return None
        spec = self.registry.get("report.generate")
        if spec is None:
            return None
        result = self.executor.execute(spec)
        if result.blocked:
            state.action_history.append(result.to_dict())
            self._trace_result(state, result, state.iteration + 1)
            self._sync_circuit_state(state)
            decision = getattr(result.decision, "status", None)
            if state.status not in ("suspended", "budget_exhausted", "halted"):
                state.status = (
                    "awaiting_approval"
                    if decision == GateStatus.APPROVAL_REQUIRED
                    else "halted"
                )
            state.pending_approval_id = str(
                getattr(result.decision, "approval_id", "") or ""
            )
            state.pending_action = (
                result.action_id
                if state.pending_approval_id
                else ""
            )
            if state.status not in ("suspended", "budget_exhausted"):
                state.stop_reason = result.reason or result.status
            if getattr(result, "journal_error", False):
                state.safe_mode = True
                state.error = result.error or result.reason
            notice = getattr(result.decision, "operator_notice", None)
            if notice:
                state.operator_notices.append(
                    {
                        "action_id": result.action_id,
                        "mode": getattr(
                            getattr(result.decision, "mode", None), "value", ""
                        ),
                        "impact_class": getattr(
                            getattr(result.decision, "impact_class", None), "value", ""
                        ),
                        "notice": notice,
                    }
                )
            self._save_state(state)
        else:
            self._feedback(state, result)
        if not result.blocked and result.status == "error":
            state.status = "error"
            state.stop_reason = result.error or "report generation failed"
        return result

    def _write_summary(self, state: MissionState) -> None:
        try:
            from mission_report import write_summary

            write_summary(self.out_dir, state, audit_path=self.out_dir / "gate-audit.jsonl")
        except Exception as exc:
            print(f"  [MISSION] summary write failed: {type(exc).__name__}: {exc}")

    def _wait_for_approval(self, state: MissionState) -> str:
        approval_id = str(state.pending_approval_id or "").strip()
        if self.gate is None or not approval_id:
            state.status = "halted"
            state.stop_reason = "no pending approval to wait for"
            self._save_state(state)
            return "missing"
        deadline = time.monotonic() + self.approval_timeout
        print(
            f"  [MISSION] waiting up to {self.approval_timeout}s for approval "
            f"{approval_id}"
        )
        while True:
            request = self.gate.approval_channel.get(approval_id)
            if request is None:
                state.status = "halted"
                state.stop_reason = f"pending approval disappeared: {approval_id}"
                self._save_state(state)
                return "missing"
            status = request.effective_status(self.gate.clock())
            if status == ApprovalStatus.APPROVED.value:
                authorization = self.gate.activate_approval(approval_id)
                if authorization is None:
                    state.status = "halted"
                    state.stop_reason = (
                        f"approval {approval_id} failed binding or integrity validation"
                    )
                    self._save_state(state)
                    return "invalid"
                if authorization.scope == "mission":
                    state.human_authorization = authorization.to_dict()
                self._remember_authorization(
                    state,
                    {
                        "approval_id": authorization.approval_id,
                        "authorization": authorization.to_dict(),
                    },
                    "resume",
                )
                self.context.clear_authorization_cache()
                state.status = "running"
                state.stop_reason = ""
                state.pending_approval_id = ""
                state.pending_action = ""
                self._save_state(state)
                print(f"  [MISSION] approval {approval_id} granted; resuming")
                return "approved"
            if status in {
                ApprovalStatus.DENIED.value,
                ApprovalStatus.REVOKED.value,
            }:
                state.status = "halted"
                state.stop_reason = f"approval {status}: {approval_id}"
                self._save_state(state)
                return status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                state.status = "awaiting_approval"
                state.stop_reason = (
                    f"timed out after {self.approval_timeout}s waiting for approval"
                )
                self._save_state(state)
                return "timeout"
            time.sleep(min(self.approval_poll_interval, max(0.01, remaining)))

    def _validate_requested_approval(self, state: MissionState) -> None:
        requested = self.resume_approval_id
        if not requested:
            return
        if state.status in ("done", "halted"):
            raise ValueError(
                f"mission is {state.status}; cannot resume with an approval"
            )
        pending_id = str(state.pending_approval_id or "").strip()
        if not pending_id:
            raise ValueError("mission has no pending approval")
        if pending_id != requested:
            raise ValueError(
                f"approval {requested} does not match pending approval {pending_id}"
            )
        if self.gate is None:
            raise ValueError("approval resume requires a risk gate")
        request = self.gate.approval_channel.get(requested)
        if request is None:
            raise ValueError(f"approval not found: {requested}")
        status = request.effective_status(self.gate.clock())
        if status == ApprovalStatus.PENDING.value:
            raise ValueError(
                f"approval {requested} is still pending; decide it first"
            )
        if status != ApprovalStatus.APPROVED.value:
            raise ValueError(f"approval {requested} is {status}")
        pending_action = str(state.pending_action or "").strip()
        if pending_action.lower() == "plan" or not pending_action:
            if not request.matches(
                action="PLAN",
                target=self.target,
                mission_id=state.mission_id,
                goal=self.goal,
                kind="plan",
            ):
                raise ValueError("approval does not match the mission plan")
        else:
            spec = self.registry.get(pending_action)
            if spec is None:
                raise ValueError(f"unknown pending action: {pending_action}")
            if not request.matches(
                action=spec.risk_action,
                target=self.target,
                mission_id=state.mission_id,
                goal=self.goal,
            ):
                raise ValueError("approval does not match the pending action")
        authorization = self.gate.activate_approval(requested)
        if authorization is None:
            raise ValueError(
                f"approval {requested} failed binding or integrity validation"
            )
        if authorization.scope == "mission":
            state.human_authorization = authorization.to_dict()
        self._remember_authorization(
            state,
            {
                "approval_id": authorization.approval_id,
                "authorization": authorization.to_dict(),
            },
            "resume",
        )
        state.pending_approval_id = ""
        state.pending_action = ""
        self._save_state(state)
        print(f"  [MISSION] resuming with approval {requested}")

    def _traffic_proxy_context(self) -> Dict[str, Any]:
        metadata: Dict[str, Any] = {}
        getter = getattr(self.context, "execution_metadata", None)
        if callable(getter):
            try:
                raw = getter() or {}
                if isinstance(raw, Mapping):
                    metadata = dict(raw)
            except Exception:
                metadata = {}
        return {
            "action_id": str(metadata.get("action_id", "") or ""),
            "request_id": str(metadata.get("request_id", "") or ""),
            "scope_version": metadata.get("scope_version"),
            "scope_version_hash": str(
                metadata.get("scope_version_hash", "") or ""
            ),
        }

    def _halt_network_integrity(self, state: MissionState, message: str) -> None:
        text = str(message) or "traffic proxy integrity error"
        if "Integrity-Error" not in text:
            text = f"Integrity-Error: {text}"
        self._halt_scope_integrity(state, text)

    def _ensure_traffic_proxy(self, state: MissionState) -> bool:
        proxy = getattr(self, "_traffic_proxy", None)
        if proxy is not None:
            try:
                health = proxy.health()
            except Exception as exc:
                health = {"healthy": False, "failure_reason": str(exc)}
            if health.get("healthy"):
                return True
            reason = str(
                health.get("failure_reason")
                or "; ".join(health.get("errors", []) or [])
                or "traffic proxy is unhealthy"
            )
            self._halt_network_integrity(
                state, f"traffic proxy is unhealthy: {reason}"
            )
            return False
        if self.gate is None or getattr(self.gate, "gate_absent", False):
            return True
        store = getattr(self, "scope_version_store", None)
        if store is None:
            self._halt_network_integrity(state, "scope version store is unavailable")
            return False
        mission_id = str(state.mission_id or "")
        if not mission_id:
            self._halt_network_integrity(state, "mission correlation is unavailable")
            return False
        branch_id = str(state.branch_id or self.branch_id or "main").strip() or "main"
        proxy = None
        try:
            from traffic_proxy import LocalTrafficProxy, ScopeTrafficPolicy

            self.mission_dir.mkdir(parents=True, exist_ok=True)
            policy = ScopeTrafficPolicy(
                store,
                mission_id=mission_id,
                branch_id=branch_id,
                resolver=self.scope_resolver,
            )
            evidence_path = self.mission_dir / "network-evidence.jsonl"
            unix_socket_raw = str(
                os.environ.get("PENTX_PROXY_SOCKET", "") or ""
            ).strip()
            if unix_socket_raw:
                unix_socket_path: Optional[Path] = Path(unix_socket_raw)
            else:
                runtime_raw = str(
                    os.environ.get("PENTX_PROXY_RUNTIME_DIR", "") or ""
                ).strip()
                unix_socket_path = (
                    Path(runtime_raw) / "proxy.sock" if runtime_raw else None
                )
            proxy = LocalTrafficProxy(
                evidence_path,
                mission_id=mission_id,
                branch_id=branch_id,
                policy=policy,
                actor="agent:mission-controller",
                context_provider=self._traffic_proxy_context,
                upstream_proxy=self.proxy_url,
                unix_socket_path=unix_socket_path,
            )
            proxy.start()
            proxy.install_environment()
        except Exception as exc:
            try:
                if proxy is not None:
                    proxy.stop()
            except Exception:
                pass
            self._halt_network_integrity(
                state, f"traffic proxy unavailable: {exc}"
            )
            return False
        self._traffic_proxy = proxy
        self.scope_traffic_policy = policy
        setter = getattr(self.context, "set_traffic_proxy", None)
        if callable(setter):
            setter(proxy)
        return True

    def _traffic_proxy_failure(self) -> str:
        proxy = getattr(self, "_traffic_proxy", None)
        if proxy is None:
            return ""
        reason = str(getattr(proxy, "failure_reason", "") or "")
        if reason:
            return reason
        try:
            health = proxy.health()
        except Exception as exc:
            return f"traffic proxy health check failed: {exc}"
        if health.get("healthy"):
            return ""
        reason = str(
            health.get("failure_reason")
            or "; ".join(health.get("errors", []) or [])
            or "traffic proxy is unhealthy"
        )
        try:
            proxy.trip_failure(reason)
        except Exception:
            pass
        return reason

    def _stop_traffic_proxy(self) -> None:
        proxy = getattr(self, "_traffic_proxy", None)
        if proxy is None:
            return
        try:
            proxy.stop()
        except Exception:
            pass
        self._traffic_proxy = None
        setter = getattr(self.context, "set_traffic_proxy", None)
        if callable(setter):
            try:
                setter(None)
            except Exception:
                pass

    def run(self) -> MissionState:
        try:
            with execution_backend_scope(self.execution_selection):
                return self._run()
        finally:
            self._stop_traffic_proxy()

    def _run(self) -> MissionState:
        state = self._load_state()
        self._ensure_session_scope(state)
        metadata_setter = getattr(self.context, "set_execution_metadata", None)
        if callable(metadata_setter):
            metadata_setter(
                mission_id=state.mission_id,
                engagement_mode=str(self.engagement_mode or ""),
                target=self.target,
                scope=self.context.scope or self.scope or [self.target],
                **self._execution_metadata_fields(),
            )
        if not self._open_journal(state):
            self._write_summary(state)
            return state
        self._validate_requested_approval(state)
        if state.status in ("done", "halted") and not self.fresh:
            print(f"  [MISSION] existing state is {state.status}: {state.stop_reason}")
            self._write_summary(state)
            return state
        if state.status in ("awaiting_mandate", "mandate_invalid") and not self.fresh:
            if not self._ensure_mandate(state):
                self._write_summary(state)
                return state

        if not self._ensure_mandate(state):
            self._write_summary(state)
            return state
        branch_available = self._sync_circuit_state(state)
        self._sync_mode_notice(state)
        if (
            not self.fresh
            and not branch_available
            and state.status in ("suspended", "budget_exhausted", "halted")
        ):
            state.stop_reason = state.stop_reason or state.status
            self._save_state(state)
            self._write_summary(state)
            print(
                f"  [MISSION] {state.status}: {state.stop_reason}; "
                "operator action required"
            )
            return state
        self._save_state(state)
        if not self._ensure_plan_approval(state):
            self._write_summary(state)
            return state
        if not self._ensure_traffic_proxy(state):
            self._write_summary(state)
            return state
        self._apply_action_approvals(state)
        self._run_calibration(state)
        proxy_failure = self._traffic_proxy_failure()
        if proxy_failure:
            self._halt_network_integrity(state, proxy_failure)
            self._write_summary(state)
            return state

        state.status = "running"
        state.stop_reason = ""
        state.finished_at = None
        self._save_state(state)
        self._started_monotonic = time.monotonic()

        while state.iteration < self.max_iterations:
            proxy_failure = self._traffic_proxy_failure()
            if proxy_failure:
                self._halt_network_integrity(state, proxy_failure)
                break
            if not self._sync_circuit_state(state):
                self._save_state(state)
                break
            if state.status not in ("running",):
                state.status = "running"
            if self._budget_exceeded():
                state.status = "budget_exhausted"
                state.stop_reason = f"mission budget of {self.budget_seconds}s exceeded"
                self._generate_report(state)
                break

            findings = self._observe(state)
            if self._graph_unavailable or state.status != "running":
                break
            self._refresh_technique_actions()
            budget_status = None
            detection_status = None
            if self.gate is not None and not getattr(self.gate, "gate_absent", False):
                budget_method = getattr(self.gate, "budget_status", None)
                if callable(budget_method):
                    try:
                        budget_status = budget_method()
                    except Exception:
                        budget_status = {"state": "unavailable"}
                detection_method = getattr(self.gate, "detection_status", None)
                if callable(detection_method):
                    try:
                        detection_status = detection_method()
                    except Exception:
                        detection_status = {"score": 1.0}
            plan = None
            plan_started = time.monotonic()
            confidence_now = _utc_now()
            graph_confidence = self._graph_confidence_map(
                state,
                findings,
                now=confidence_now,
                policy=self.confidence_policy,
            )
            graph_version_value = None
            if self.graph_loader is not None:
                graph_version_value = int(
                    self.graph_loader.graph.graph_version
                )
            performance_values = (
                ("graph_confidence", graph_confidence),
                ("now", confidence_now),
                ("confidence_policy", self.confidence_policy),
                ("graph_version", graph_version_value),
                ("scope_fingerprint", self._graph_scope_fingerprint),
                ("degraded_mode", self._graph_performance_degraded),
                ("graph_degraded", self._graph_degraded_value(state)),
                ("performance_budget", self._performance_budget),
            )
            if hasattr(self.planner, "plan"):
                plan_kwargs: Dict[str, Any] = {}
                for name, value in performance_values:
                    if self._planner_accepts(self.planner.plan, name):
                        plan_kwargs[name] = value
                plan = self.planner.plan(
                    state,
                    findings,
                    self.profile,
                    self.coverage,
                    budget=budget_status,
                    detection_score=detection_status,
                    **plan_kwargs,
                )
                spec = plan.action if plan is not None else None
                if plan is not None:
                    self._record_planner_fallback(state, plan)
                    state.metadata["disambiguation"] = {
                        "required": bool(
                            getattr(
                                plan,
                                "disambiguation",
                                getattr(plan, "disambiguation_needed", False),
                            )
                        ),
                        "reason": str(
                            getattr(plan, "disambiguation_reason", "") or ""
                        ),
                    }
                elif spec is None:
                    state.metadata["disambiguation"] = {
                        "required": bool(graph_confidence),
                        "reason": (
                            "confidence_below_minimum"
                            if graph_confidence
                            else "no_feasible_action"
                        ),
                    }
            else:
                action_kwargs: Dict[str, Any] = {}
                for name, value in performance_values:
                    if self._planner_accepts(self.planner.next_action, name):
                        action_kwargs[name] = value
                spec = self.planner.next_action(
                    state,
                    findings,
                    self.profile,
                    self.coverage,
                    **action_kwargs,
                )
            self._record_plan_performance(
                state, (time.monotonic() - plan_started) * 1000.0
            )
            if spec is None:
                state.status = "done"
                state.stop_reason = "no remaining actions"
                break

            iteration = state.iteration + 1
            self._trace_decision(state, findings, spec, iteration, plan=plan)
            executor_kwargs: Dict[str, Any] = {}
            if plan is not None and self._planner_accepts(
                self.executor.execute, "plan"
            ):
                executor_kwargs["plan"] = plan
            result = self.executor.execute(spec, **executor_kwargs)
            proxy_failure = self._traffic_proxy_failure()
            if proxy_failure:
                self._halt_network_integrity(state, proxy_failure)
                break

            if result.blocked:
                state.action_history.append(result.to_dict())
                self._trace_result(state, result, iteration)
                branch_available = self._sync_circuit_state(state)
                decision = getattr(result.decision, "status", None)
                if branch_available:
                    state.status = (
                        "awaiting_approval"
                        if decision == GateStatus.APPROVAL_REQUIRED
                        else "halted"
                    )
                state.pending_approval_id = str(
                    getattr(result.decision, "approval_id", "") or ""
                )
                state.pending_action = (
                    result.action_id
                    if state.pending_approval_id
                    else ""
                )
                if branch_available or not state.stop_reason:
                    state.stop_reason = result.reason or result.status
                if getattr(result, "journal_error", False):
                    state.safe_mode = True
                    state.error = result.error or result.reason
                notice = getattr(result.decision, "operator_notice", None)
                if notice:
                    state.operator_notices.append(
                        {
                            "action_id": result.action_id,
                            "mode": getattr(
                                getattr(result.decision, "mode", None), "value", ""
                            ),
                            "impact_class": getattr(
                                getattr(result.decision, "impact_class", None), "value", ""
                            ),
                            "notice": notice,
                        }
                    )
                self._save_state(state)
                print(
                    f"  [OODA {state.iteration + 1}] {result.action_id}: "
                    f"{result.status} ({state.stop_reason})"
                )
                if (
                    state.status == "awaiting_approval"
                    and self.wait_approval
                ):
                    outcome = self._wait_for_approval(state)
                    if outcome == "approved":
                        continue
                break

            self._feedback(state, result)

            if state.status in ("suspended", "budget_exhausted", "halted"):
                break
            if result.status == "error":
                state.status = "error"
                state.stop_reason = result.error or "action failed"
                break
            if spec.terminal:
                state.status = "done"
                state.stop_reason = "report generated"
                break
            if self._no_progress_exhausted(state, self._findings()):
                state.stop_reason = (
                    f"no new findings after {state.no_new_rounds} iteration(s)"
                )
                self._generate_report(state)
                if state.status == "running":
                    state.status = "done"
                break

        if state.status == "running":
            state.status = "done"
            state.stop_reason = "maximum iterations reached"
            self._generate_report(state)

        if not self._graph_unavailable:
            self._finalize_graph(state)

        if state.status not in ("suspended", "awaiting_approval"):
            if not state.finished_at:
                state.finished_at = _utc_now()
        self._save_state(state)
        self._write_summary(state)
        print(
            f"  [MISSION] {state.status} after {state.iteration} iteration(s); "
            f"findings={state.findings_count}"
        )
        return state
