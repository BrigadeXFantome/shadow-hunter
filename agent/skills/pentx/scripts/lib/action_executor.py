#!/usr/bin/env python3
"""Unified phase/action executor for the pentx mission controller."""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from action_journal import (
    ActionJournal,
    COMPENSATED,
    COMPENSATION_FAILED,
    DENIED,
    EXECUTED,
    FAILED,
    SIMULATED,
    SUSPENDED,
)
from action_registry import ActionRegistry, ActionSpec
from decision_rationale import decision_rationale_payload
from execution_policy import (
    AdaptiveDirective,
    ExecutionMode,
    ImpactClass,
    ResistanceSignal,
    is_irreversible,
    reduce_profile,
)
from pentx_common import (
    FindingsStore,
    PHASE_DIRECTORIES,
    clear_http_profile,
    http_observation_recorder,
    set_http_profile,
)
from risk_gate import ExecutionFeedback, GateBlocked


@dataclass
class ActionResult:
    action_id: str
    status: str
    findings_before: int = 0
    findings_after: int = 0
    new_findings: int = 0
    duration_ms: float = 0.0
    error: Optional[str] = None
    reason: str = ""
    decision: Any = None
    attempts: int = 1
    mode: str = ""
    impact_class: str = ""
    resistance: Optional[Dict[str, Any]] = None
    directive: Optional[Dict[str, Any]] = None
    detection: Optional[Dict[str, Any]] = None
    journal_error: bool = False
    compensation: Optional[Any] = None
    reason_code: str = ""
    outcome: str = ""

    @property
    def blocked(self) -> bool:
        return self.status in (
            "blocked",
            "awaiting_approval",
            "halted",
            COMPENSATION_FAILED,
            "compensation_failed",
        )

    def to_dict(self) -> Dict[str, Any]:
        payload = {
            "action_id": self.action_id,
            "status": self.status,
            "findings_before": self.findings_before,
            "findings_after": self.findings_after,
            "new_findings": self.new_findings,
            "duration_ms": round(self.duration_ms, 3),
            "error": self.error,
            "reason": self.reason,
            "attempts": self.attempts,
            "mode": self.mode,
            "impact_class": self.impact_class,
            "resistance": self.resistance,
            "directive": self.directive,
            "detection": self.detection,
            "journal_error": self.journal_error,
            "reason_code": self.reason_code,
            "outcome": self.outcome or self.status,
        }
        compensation = getattr(self.compensation, "to_dict", None)
        payload["compensation"] = (
            compensation() if callable(compensation) else self.compensation
        )
        decision = getattr(self.decision, "to_dict", None)
        if callable(decision):
            payload["decision"] = decision()
        return payload


class ActionExecutor:
    def __init__(
        self,
        target: str,
        out_dir: Any,
        base_url: str,
        context: Any,
        gate: Any = None,
        registry: Optional[ActionRegistry] = None,
        *,
        safe_mode: bool = False,
        no_exploit: bool = False,
        fast: bool = False,
        skip_nmap: bool = False,
        skip_nuclei: bool = False,
        no_rea: bool = False,
        technique_actions: Optional[Any] = None,
        compensation_controller: Optional[Any] = None,
        compensation_plans: Optional[Any] = None,
        compensation_plan_resolver: Optional[Any] = None,
        engagement_mode: Optional[str] = None,
    ):
        self.target = target
        self.out_dir = Path(out_dir)
        self.base_url = base_url
        self.context = context
        self.gate = gate
        self.compensation_controller = compensation_controller
        self.compensation_plans = compensation_plans
        self.compensation_plan_resolver = compensation_plan_resolver
        self.engagement_mode = engagement_mode
        self.registry = registry or ActionRegistry()
        self.safe_mode = bool(safe_mode)
        self.no_exploit = bool(no_exploit)
        self.fast = bool(fast)
        self.skip_nmap = bool(skip_nmap or fast)
        self.skip_nuclei = bool(skip_nuclei or fast)
        self.no_rea = bool(no_rea)
        self.journal: Optional[ActionJournal] = None
        self.set_technique_actions(technique_actions)

    def set_registry(self, registry: ActionRegistry) -> None:
        self.registry = registry

    def set_journal(self, journal: Optional[ActionJournal]) -> None:
        self.journal = journal

    def set_compensation_controller(self, controller: Optional[Any]) -> None:
        self.compensation_controller = controller

    def set_compensation_plans(self, plans: Optional[Any]) -> None:
        self.compensation_plans = plans

    def set_engagement_mode(self, engagement_mode: Optional[str]) -> None:
        self.engagement_mode = engagement_mode

    def _audit_engagement_mode(self) -> str:
        from compensation import normalize_engagement_mode

        try:
            normalized = normalize_engagement_mode(self.engagement_mode)
        except Exception:
            return str(self.engagement_mode or "")
        return str(normalized or "")

    def _findings_engagement_mode(self) -> Optional[str]:
        from compensation import normalize_engagement_mode

        try:
            return normalize_engagement_mode(self.engagement_mode)
        except Exception:
            return None

    def set_technique_actions(self, action_ids: Any = None) -> None:
        self.technique_actions = {
            str(item).strip()
            for item in (action_ids or [])
            if str(item).strip()
        }

    def findings(self) -> List[Dict[str, Any]]:
        dirs = [
            self.out_dir / PHASE_DIRECTORIES[phase]
            for phase in (1, 2, 3, 4)
        ]
        return FindingsStore.merge_dirs(
            dirs,
            engagement_mode=self._findings_engagement_mode(),
            context=self.context,
        )

    @staticmethod
    def _keys(findings: List[Dict[str, Any]]) -> set:
        return {str(item.get("key", "")) for item in findings if item.get("key")}

    def _gate_action(self, spec: ActionSpec):
        phase_context = self.context.for_phase(spec.phase)
        return phase_context.authorize_phase(
            spec.risk_action,
            f"Phase {spec.phase}",
            phase=spec.phase,
        )

    def _skip_reason(self, spec: ActionSpec) -> str:
        if spec.action_id == "scan.discovery" and self.skip_nmap:
            return "nmap scan skipped by flags"
        if spec.action_id == "vuln.assess" and self.skip_nuclei:
            return "vulnerability assessment skipped by flags"
        if spec.action_id == "exploit.validate":
            if self.no_exploit:
                return "exploitation disabled by --no-exploit"
            if self.safe_mode and not self._human_covers("EXPLOIT_OTHER"):
                return "safe mode (no human authorization)"
        if (
            spec.action_id in {"infra.network_services", "infra.remote_access"}
            and self.skip_nmap
        ):
            return "nmap scan skipped by flags"
        return ""

    def _human_covers(self, action: str) -> bool:
        if self.gate is None:
            return False
        try:
            return bool(
                self.gate.human_covers(action, self.target, self.context.goal)
            )
        except Exception:
            return False

    def _skip_checks(self) -> set:
        skipped = set()
        if "web.http_surface" in self.technique_actions:
            skipped.update({"security_headers", "weak_auth", "auth_bypass"})
        if "web.tls_posture" in self.technique_actions:
            skipped.add("tls")
        if "web.auth_flow" in self.technique_actions:
            skipped.update({"jwt", "token", "csrf"})
        if "api.authz" in self.technique_actions:
            skipped.update({"privilege", "graphql"})
        return skipped

    def _run_phase(self, spec: ActionSpec):
        from technique_actions import run_technique, supported_actions

        if spec.action_id in supported_actions():
            return run_technique(
                spec.action_id,
                self.target,
                self.out_dir,
                self.base_url,
                self.context,
            )
        if spec.action_id == "recon.surface":
            import phase_recon

            return phase_recon.run(
                self.target,
                out_dir=self.out_dir,
                base_url=self.base_url,
                no_rea=self.no_rea,
                context=self.context.for_phase(1),
                skip_cloud_metadata="cloud.metadata" in self.technique_actions,
                skip_api_discovery="api.schema" in self.technique_actions,
                skip_nuclei=self.skip_nuclei,
            )
        if spec.action_id == "scan.discovery":
            import phase_scan

            live_path = self.out_dir / "phase1-recon" / "live.txt"
            return phase_scan.run(
                self.target,
                out_dir=self.out_dir,
                base_url=self.base_url,
                phase1_live=str(live_path) if live_path.exists() else None,
                context=self.context.for_phase(2),
                skip_nmap=(
                    self.skip_nmap
                    or "infra.network_services" in self.technique_actions
                ),
            )
        if spec.action_id == "vuln.assess":
            import phase_vuln

            return phase_vuln.run(
                self.target,
                out_dir=self.out_dir,
                base_url=self.base_url,
                context=self.context.for_phase(3),
                skip_checks=self._skip_checks(),
            )
        if spec.action_id == "exploit.validate":
            import phase_exploit

            return phase_exploit.run(
                self.target,
                out_dir=self.out_dir,
                base_url=self.base_url,
                gate=self.gate,
                goal=self.context.goal,
                context=self.context.for_phase(4),
            )
        if spec.action_id == "report.generate":
            import report_gen

            return report_gen.run(out_dir=self.out_dir, target=self.target)
        raise ValueError(f"unknown action: {spec.action_id}")

    def _scope_version_info(self) -> tuple[int, str]:
        metadata_getter = getattr(self.context, "execution_metadata", None)
        if callable(metadata_getter):
            try:
                metadata = metadata_getter() or {}
                if "scope_version" in metadata or "scope_version_hash" in metadata:
                    return (
                        int(metadata.get("scope_version", 0) or 0),
                        str(metadata.get("scope_version_hash", "") or ""),
                    )
            except Exception:
                pass
        gate = self.gate or getattr(self.context, "gate", None)
        store = (
            getattr(gate, "scope_version_store", None)
            if gate is not None
            else None
        )
        if store is None:
            store = getattr(self.context, "scope_version_store", None)
        if store is not None:
            try:
                if bool(store.initialized):
                    version = store.current_version()
                    return (int(version.version), str(version.content_hash))
            except Exception:
                pass
        return (0, "")

    def _action_fingerprint(self, spec: ActionSpec) -> str:
        scope_version, scope_version_hash = self._scope_version_info()
        material = (
            f"{spec.action_id}|{spec.phase}|{self.target}|"
            f"{scope_version}|{scope_version_hash}"
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _journal_start(
        self,
        spec: ActionSpec,
        *,
        decision: str,
        tier: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
        plan: Any = None,
    ) -> tuple[Optional[Dict[str, Any]], Optional[ActionResult]]:
        if self.journal is None:
            return None, None
        try:
            payload = {
                "phase": spec.phase,
                "risk_action": spec.risk_action,
                "requires_confirmed": bool(spec.requires_confirmed),
                "terminal": bool(spec.terminal),
            }
            payload.update(details or {})
            scope_version, scope_version_hash = self._scope_version_info()
            if scope_version or scope_version_hash:
                payload["scope_version"] = scope_version
                payload["scope_version_hash"] = scope_version_hash
            rationale = decision_rationale_payload(plan)
            if rationale is not None:
                payload["decision_rationale"] = rationale
            event = self.journal.record_decision(
                action_id=spec.action_id,
                decision=decision,
                tier=tier,
                target=self.target,
                status=status,
                action_fingerprint=self._action_fingerprint(spec),
                details=payload,
            )
            return event, None
        except Exception as exc:
            return None, ActionResult(
                action_id=spec.action_id,
                status="halted",
                reason=(
                    "action journal decision write failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
                error=str(exc),
                journal_error=True,
                outcome=SUSPENDED,
            )

    def _journal_finish(
        self,
        spec: ActionSpec,
        decision_event: Optional[Dict[str, Any]],
        result: ActionResult,
        *,
        status: str,
        tier: str,
        decision: str,
        details: Optional[Dict[str, Any]] = None,
        plan: Any = None,
    ) -> Optional[ActionResult]:
        result.outcome = str(status or "")
        if self.journal is None or decision_event is None:
            return None
        payload = {
            "phase": spec.phase,
            "risk_action": spec.risk_action,
            "result_status": result.status,
            "duration_ms": round(float(result.duration_ms), 3),
            "findings_before": int(result.findings_before),
            "findings_after": int(result.findings_after),
            "new_findings": int(result.new_findings),
            "attempts": int(result.attempts),
            "mode": str(result.mode or ""),
            "impact_class": str(result.impact_class or ""),
            "error": bool(result.error),
        }
        if result.compensation is not None:
            comp_payload = getattr(result.compensation, "to_dict", None)
            comp_dict = (
                comp_payload() if callable(comp_payload) else result.compensation
            )
            payload["compensation"] = comp_dict
            if isinstance(comp_dict, Mapping):
                payload["compensation_status"] = comp_dict.get("status", "")
                payload["compensation_plan_hash"] = comp_dict.get("plan_hash", "")
                payload["compensation_reason_code"] = comp_dict.get(
                    "reason_code", ""
                )
        if result.reason_code:
            payload["reason_code"] = result.reason_code
        payload.update(details or {})
        try:
            rationale = decision_rationale_payload(plan)
            if rationale is not None:
                payload["decision_rationale"] = rationale
            self.journal.record_settlement(
                decision_event_id=str(decision_event.get("event_id", "")),
                action_id=spec.action_id,
                decision=decision,
                tier=tier,
                target=self.target,
                status=status,
                details=payload,
            )
            return None
        except Exception as exc:
            return ActionResult(
                action_id=spec.action_id,
                status="halted",
                findings_before=result.findings_before,
                findings_after=result.findings_after,
                new_findings=result.new_findings,
                duration_ms=result.duration_ms,
                error=str(exc),
                reason=(
                    "action journal settlement write failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
                decision=result.decision,
                attempts=result.attempts,
                mode=result.mode,
                impact_class=result.impact_class,
                resistance=result.resistance,
                directive=result.directive,
                journal_error=True,
                outcome=result.outcome or str(status or ""),
            )

    def _settlement_status(self, result: ActionResult) -> str:
        if result.status == COMPENSATION_FAILED or result.status == "compensation_failed":
            return COMPENSATION_FAILED
        if result.status in ("completed", "adapted", "resisted"):
            comp = result.compensation
            if comp is not None:
                comp_status = str(getattr(comp, "status", "") or "")
                if comp_status == COMPENSATION_FAILED:
                    return COMPENSATION_FAILED
                if comp_status == COMPENSATED:
                    return COMPENSATED
                if comp_status == SIMULATED:
                    return SIMULATED
            constraints = (result.directive or {}).get("constraints") or {}
            profile = (result.directive or {}).get("profile") or {}
            dry_run = bool(constraints.get("dry_run")) or (
                isinstance(profile, Mapping) and bool(profile.get("dry_run"))
            )
            return SIMULATED if dry_run else EXECUTED
        if result.status == "error":
            return FAILED
        if result.status in ("awaiting_approval", "halted"):
            return SUSPENDED
        return DENIED

    def _decision_tier(self, decision: Any) -> str:
        return str(getattr(decision, "canonical_tier", "") or "N/A")

    def _decision_text(self, decision: Any, default: str) -> str:
        status = getattr(decision, "status", None)
        return str(getattr(status, "value", status or default))

    def _compensation_plan_for(self, spec: ActionSpec, profile: Any) -> Any:
        from compensation import CompensationPlanInvalid

        action_id = str(
            getattr(profile, "action_id", "") or spec.risk_action
        ).strip().upper()
        resolver = self.compensation_plan_resolver
        if resolver is not None:
            if not callable(resolver):
                raise CompensationPlanInvalid(
                    "compensation_plan_resolver must be callable"
                )
            try:
                return resolver(action_id)
            except KeyError:
                return None
        plans = self.compensation_plans
        if plans is None:
            return None
        if not isinstance(plans, Mapping):
            raise CompensationPlanInvalid(
                "compensation_plans must be a mapping"
            )
        if action_id in plans:
            return plans[action_id]
        if spec.action_id in plans:
            return plans[spec.action_id]
        for key, value in plans.items():
            if str(key).strip().upper() == action_id:
                return value
        return None

    def _sync_compensation_runtime(self, controller: Any) -> None:
        if self.journal is not None and getattr(controller, "journal", None) is None:
            setter = getattr(controller, "set_journal", None)
            if callable(setter):
                setter(self.journal)
        if (
            getattr(controller, "circuit_breaker", None) is None
            and self.gate is not None
        ):
            try:
                breaker = getattr(self.gate, "circuit_breaker", None)
            except Exception:
                breaker = None
            if breaker is not None and (
                callable(getattr(breaker, "suspend", None))
                or callable(getattr(breaker, "status", None))
                or hasattr(breaker, "state")
            ):
                setter = getattr(controller, "set_circuit_breaker", None)
                if callable(setter):
                    setter(breaker)

    def _prepare_compensation(
        self,
        spec: ActionSpec,
        auth: Any,
        directive: Any,
    ) -> tuple[Optional[Dict[str, Any]], Optional[tuple[str, str]]]:
        from compensation import (
            COMPENSATION_EXCEPTION_ENGAGEMENT_MODES,
            CompensationError,
            effective_authorization_tier,
            normalize_engagement_mode,
            require_compensation_plan,
        )

        try:
            engagement_mode = normalize_engagement_mode(self.engagement_mode)
        except CompensationError as exc:
            return None, (exc.reason_code, str(exc))
        profile = (
            getattr(auth.decision, "destruction_profile", None)
            or spec.destruction_profile
        )
        if profile is None:
            return None, (
                "compensation_profile_unavailable",
                "destructive action has no valid destruction profile",
            )
        profile_action = str(
            getattr(profile, "action_id", "") or spec.risk_action
        ).strip().upper()
        try:
            raw_plan = self._compensation_plan_for(spec, profile)
            plan = require_compensation_plan(
                raw_plan,
                action_id=profile_action,
                profile=profile,
                engagement_mode=engagement_mode,
            )
            if plan is not None and getattr(
                auth.decision, "destruction_profile", None
            ) is not None:
                validator = getattr(auth.decision, "validate_compensation", None)
                if callable(validator):
                    plan = validator(plan) or plan
        except CompensationError as exc:
            return None, (exc.reason_code, str(exc))
        constraints = getattr(directive, "constraints", None) or {}
        simulation = bool(
            (constraints.get("dry_run") if isinstance(constraints, Mapping) else False)
            or getattr(getattr(directive, "profile", None), "dry_run", False)
        )
        if plan is None:
            bypass = bool(
                getattr(profile, "compensation_required", False)
                and engagement_mode in COMPENSATION_EXCEPTION_ENGAGEMENT_MODES
            )
            return {
                "enabled": False,
                "profile": profile,
                "plan": None,
                "simulation": simulation,
                "controller": None,
                "engagement_mode": engagement_mode or "",
                "authorization_mode": "engagement_mode" if bypass else "",
            }, None
        controller = self.compensation_controller
        if controller is None:
            return None, (
                "compensation_controller_missing",
                "a compensation controller is required for this action",
            )
        effective_tier = effective_authorization_tier(profile, plan)
        auth_tier = getattr(auth.decision, "authorization_tier", None)
        if (
            isinstance(auth_tier, int)
            and not isinstance(auth_tier, bool)
            and auth_tier < effective_tier
        ):
            return None, (
                "compensation_tier_insufficient",
                f"effective tier {effective_tier} requires authorization tier "
                f"{effective_tier}, gate authorized tier {auth_tier}",
            )
        self._sync_compensation_runtime(controller)
        return {
            "enabled": True,
            "profile": profile,
            "plan": plan,
            "simulation": simulation,
            "controller": controller,
            "engagement_mode": engagement_mode or "",
            "authorization_mode": "compensation_plan",
        }, None

    def _synthetic_compensation_failure(
        self,
        plan: Any,
        spec: ActionSpec,
        reason_code: str,
        reason: str,
    ) -> Any:
        from compensation import CompensationResult

        return CompensationResult(
            status=COMPENSATION_FAILED,
            compensation_id=str(getattr(plan, "compensation_id", "") or ""),
            action_id=spec.action_id,
            target=self.target,
            possible=bool(getattr(plan, "possible", False)),
            reason_code=reason_code or "compensation_failed",
            reason=reason or "compensation failed",
            plan_hash=str(getattr(plan, "plan_hash", "") or ""),
        )

    def execute(self, spec: ActionSpec, plan: Any = None) -> ActionResult:
        before = self.findings()
        before_keys = self._keys(before)
        started = time.monotonic()
        audit_scope = list(getattr(self.context, "scope", []) or [])
        if not audit_scope and self.target:
            audit_scope = [self.target]
        mission_id = str(getattr(self.journal, "mission_id", "") or "")
        metadata_setter = getattr(self.context, "set_execution_metadata", None)
        if callable(metadata_setter):
            try:
                metadata_setter(
                    mission_id=mission_id,
                    action_id=spec.action_id,
                    request_id=f"req_{uuid.uuid4().hex}",
                    engagement_mode=self._audit_engagement_mode(),
                    target=self.target,
                    scope=audit_scope,
                )
            except Exception:
                pass

        skip_reason = self._skip_reason(spec)
        if skip_reason:
            result = ActionResult(
                action_id=spec.action_id,
                status="skipped",
                findings_before=len(before),
                findings_after=len(before),
                reason=skip_reason,
            )
            decision_event, failure = self._journal_start(
                spec,
                decision="skip",
                tier="N/A",
                status="denied",
                details={"reason_code": "skip"},
                plan=plan,
            )
            if failure is not None:
                return failure
            failure = self._journal_finish(
                spec,
                decision_event,
                result,
                status=DENIED,
                tier="N/A",
                decision="skip",
                details={"reason_code": "skip"},
                plan=plan,
            )
            return failure or result

        auth = self._gate_action(spec)
        if not auth.allowed:
            status = "skipped" if auth.skipped else "blocked"
            decision_text = self._decision_text(auth.decision, "deny")
            tier = self._decision_tier(auth.decision)
            suspended = decision_text == "approval_required"
            result = ActionResult(
                action_id=spec.action_id,
                status=status,
                findings_before=len(before),
                findings_after=len(before),
                reason=auth.reason or "gate blocked action",
                decision=auth.decision,
            )
            decision_event, failure = self._journal_start(
                spec,
                decision=decision_text,
                tier=tier,
                status="suspended" if suspended else "denied",
                details={"gate_skipped": bool(auth.skipped)},
                plan=plan,
            )
            if failure is not None:
                return failure
            failure = self._journal_finish(
                spec,
                decision_event,
                result,
                status=SUSPENDED if suspended else DENIED,
                tier=tier,
                decision=decision_text,
                details={"gate_skipped": bool(auth.skipped)},
                plan=plan,
            )
            return failure or result

        decision_text = self._decision_text(auth.decision, "allow")
        tier = self._decision_tier(auth.decision)
        directive = getattr(auth.decision, "directive", None)
        if directive is None and auth.decision is not None:
            directive = AdaptiveDirective(
                mode=getattr(auth.decision, "mode", ExecutionMode.EXECUTE),
                profile=getattr(auth.decision, "profile", None),
                impact_class=getattr(
                    auth.decision, "impact_class", ImpactClass.DEGRADING
                ) or ImpactClass.DEGRADING,
                constraints={"apply_profile": True},
            )
        compensation_state, refusal = self._prepare_compensation(
            spec, auth, directive
        )
        if refusal is not None:
            reason_code, reason = refusal
            refusal_details = {
                "reason_code": reason_code,
                "compensation_refused": True,
            }
            audit_engagement_mode = self._audit_engagement_mode()
            if audit_engagement_mode:
                refusal_details.update(
                    {
                        "engagement_mode": audit_engagement_mode,
                        "mission_id": mission_id,
                        "action_id": spec.action_id,
                        "scope": audit_scope,
                    }
                )
            result = ActionResult(
                action_id=spec.action_id,
                status="blocked",
                findings_before=len(before),
                findings_after=len(before),
                reason=reason,
                decision=auth.decision,
                reason_code=reason_code,
            )
            decision_event, failure = self._journal_start(
                spec,
                decision="deny",
                tier=tier,
                status="denied",
                details=refusal_details,
                plan=plan,
            )
            if failure is not None:
                return failure
            failure = self._journal_finish(
                spec,
                decision_event,
                result,
                status=DENIED,
                tier=tier,
                decision="deny",
                details=refusal_details,
                plan=plan,
            )
            return failure or result

        state: Dict[str, Any] = dict(compensation_state or {})
        compensation_enabled = bool(state.get("enabled"))
        compensation_plan = state.get("plan")
        engagement_mode = str(state.get("engagement_mode", "") or "")
        authorization_mode = str(state.get("authorization_mode", "") or "")
        engagement_details: Dict[str, Any] = {}
        if engagement_mode:
            engagement_details = {
                "engagement_mode": engagement_mode,
                "authorization_mode": authorization_mode,
                "mission_id": mission_id,
                "action_id": spec.action_id,
                "scope": audit_scope,
            }
        pending_details: Dict[str, Any] = {}
        if compensation_enabled and compensation_plan is not None:
            pending_details["compensation_plan_hash"] = getattr(
                compensation_plan, "plan_hash", ""
            )
            pending_details["compensation_required"] = True
        pending_details.update(engagement_details)
        decision_event, failure = self._journal_start(
            spec,
            decision=decision_text,
            tier=tier,
            status="pending",
            details=pending_details or None,
            plan=plan,
        )
        if failure is not None:
            return failure

        current = directive
        simulation = bool(state.get("simulation"))
        compensation_result = None
        compensation_error = ""
        session = None
        if compensation_enabled:
            controller = state["controller"]
            profile = state["profile"]
            try:
                session = controller.begin(
                    compensation_plan,
                    target=self.target,
                    action_id=spec.action_id,
                    expected_action_id=profile.action_id,
                    profile=profile,
                    simulation=simulation,
                )
            except Exception as exc:
                code = str(getattr(exc, "reason_code", "") or "compensation_failed")
                raw_result = getattr(exc, "result", None)
                if raw_result is None:
                    raw_result = self._synthetic_compensation_failure(
                        compensation_plan, spec, code, str(exc)
                    )
                compensation_result = raw_result
                compensation_error = str(exc) or str(
                    getattr(raw_result, "reason", "") or "compensation failed"
                )
                duration_ms = (time.monotonic() - started) * 1000.0
                result = ActionResult(
                    action_id=spec.action_id,
                    status=COMPENSATION_FAILED,
                    findings_before=len(before),
                    findings_after=len(before),
                    duration_ms=duration_ms,
                    error=compensation_error,
                    reason=str(
                        getattr(compensation_result, "reason", "") or compensation_error
                    ),
                    decision=auth.decision,
                    attempts=0,
                    mode=getattr(getattr(directive, "mode", None), "value", ""),
                    impact_class=getattr(
                        getattr(directive, "impact_class", None), "value", ""
                    ),
                    directive=(
                        directive.to_dict()
                        if directive is not None and hasattr(directive, "to_dict")
                        else None
                    ),
                    compensation=compensation_result,
                    reason_code=str(
                        getattr(compensation_result, "reason_code", "") or code
                    ),
                )
                failure = self._journal_finish(
                    spec,
                    decision_event,
                    result,
                    status=COMPENSATION_FAILED,
                    tier=tier,
                    decision=decision_text,
                    details=engagement_details or None,
                    plan=plan,
                )
                return failure or result

        retry_budget = int(getattr(directive, "retry_budget", 0) or 0)
        impact = getattr(directive, "impact_class", ImpactClass.DEGRADING)
        if (
            directive is not None
            and getattr(directive, "profile", None) is not None
            and spec.phase <= 4
            and not is_irreversible(impact)
        ):
            retry_budget = max(1, retry_budget)
        error = None
        signal = ResistanceSignal()
        attempts = 0
        had_reduction = False
        last_detected = None
        blocked_decision = None
        intrusive_granted = False
        if not simulation and (
            compensation_enabled or authorization_mode == "engagement_mode"
        ):
            granter = getattr(
                self.context, "grant_intrusive_authorization", None
            )
            if callable(granter):
                granter(
                    action_id=spec.action_id,
                    mode=authorization_mode,
                    engagement_mode=engagement_mode,
                    plan_hash=(
                        getattr(compensation_plan, "plan_hash", "")
                        if compensation_plan is not None
                        else ""
                    ),
                    mission_id=mission_id,
                    target=self.target,
                    scope=audit_scope,
                )
                intrusive_granted = True
        if not simulation:
            for attempt in range(1 + max(0, retry_budget)):
                attempts = attempt + 1
                self.context.set_directive(current)
                apply_profile = bool(
                    (getattr(current, "constraints", {}) or {}).get("apply_profile")
                ) if current is not None else False
                set_http_profile(
                    getattr(current, "profile", None) if apply_profile else None
                )
                recorder = http_observation_recorder()
                try:
                    with recorder:
                        self._run_phase(spec)
                    error = None
                except GateBlocked as exc:
                    blocked_decision = exc.decision
                    error = None
                except Exception as exc:
                    error = f"{type(exc).__name__}: {exc}"
                finally:
                    clear_http_profile()
                signal = ResistanceSignal.from_http_observations(
                    recorder.rows,
                    error=error,
                )
                if signal.detected:
                    last_detected = signal
                if blocked_decision is not None:
                    break
                if signal.requires_reduction:
                    had_reduction = True
                if error or not signal.requires_reduction:
                    break
                if attempt >= retry_budget:
                    break
                reduced = reduce_profile(getattr(current, "profile", None))
                current = AdaptiveDirective(
                    mode=ExecutionMode.EXECUTE_ADAPTIVE,
                    profile=reduced,
                    impact_class=getattr(
                        current, "impact_class", ImpactClass.DEGRADING
                    ) or ImpactClass.DEGRADING,
                    constraints={
                        "phase": spec.phase,
                        "apply_profile": True,
                        "max_attempts": 1,
                        "dry_run": bool(getattr(reduced, "dry_run", False)),
                    },
                    retry_budget=0,
                    reasons=list(getattr(current, "reasons", []))
                    + ["retrying with a reduced profile after target resistance"],
                    operator_notice=(
                        f"Resistance detected on {spec.action_id}; "
                        "retry with reduced profile"
                    ),
                    resistance=signal,
                )
                print(
                    f"  [ADAPT] {spec.action_id}: resistance detected "
                    f"({', '.join(signal.notes) or 'signal'}); retrying with reduced profile"
                )
        if intrusive_granted:
            clearer = getattr(
                self.context, "clear_intrusive_authorization", None
            )
            if callable(clearer):
                clearer()

        duration_ms = (time.monotonic() - started) * 1000.0
        after = self.findings()
        after_keys = self._keys(after)
        new_keys = after_keys - before_keys

        if compensation_enabled and session is not None:
            controller = state["controller"]
            try:
                compensation_result = controller.compensate(session)
            except Exception as exc:
                code = str(
                    getattr(exc, "reason_code", "") or "compensation_failed"
                )
                raw_result = getattr(exc, "result", None)
                if raw_result is None:
                    raw_result = self._synthetic_compensation_failure(
                        compensation_plan, spec, code, str(exc)
                    )
                compensation_result = raw_result
                compensation_error = str(exc) or str(
                    getattr(raw_result, "reason", "") or "compensation failed"
                )

        if blocked_decision is not None:
            blocked_text = self._decision_text(blocked_decision, "deny")
            blocked_tier = self._decision_tier(blocked_decision)
            suspended = blocked_text == "approval_required"
            blocked_reason = "; ".join(blocked_decision.reasons[-3:])
            blocked_status = "blocked"
            blocked_error = None
            reason_code = ""
            if compensation_result is not None and getattr(
                compensation_result, "failed", False
            ):
                blocked_status = COMPENSATION_FAILED
                blocked_error = str(
                    getattr(compensation_result, "reason", "")
                    or compensation_error
                    or "compensation failed"
                )
                blocked_reason = f"{blocked_reason}; {blocked_error}"
                reason_code = str(
                    getattr(compensation_result, "reason_code", "")
                    or "compensation_failed"
                )
            result = ActionResult(
                action_id=spec.action_id,
                status=blocked_status,
                findings_before=len(before),
                findings_after=len(after),
                new_findings=0,
                duration_ms=duration_ms,
                error=blocked_error,
                reason=blocked_reason,
                decision=blocked_decision,
                attempts=attempts,
                mode=getattr(
                    getattr(blocked_decision, "mode", None), "value", ""
                ),
                impact_class=getattr(
                    getattr(blocked_decision, "impact_class", None), "value", ""
                ),
                resistance=last_detected.to_dict() if last_detected else None,
                compensation=compensation_result,
                reason_code=reason_code,
            )
            failure = self._journal_finish(
                spec,
                decision_event,
                result,
                status=(
                    COMPENSATION_FAILED
                    if blocked_status == COMPENSATION_FAILED
                    else SUSPENDED if suspended else DENIED
                ),
                tier=blocked_tier,
                decision=blocked_text,
                details=engagement_details or None,
                plan=plan,
            )
            return failure or result

        if simulation:
            status = "completed"
        else:
            status = "error" if error else (
                "resisted" if signal.requires_reduction else "completed"
            )
        if not simulation and not error and had_reduction and not signal.requires_reduction:
            status = "adapted"
        reason = ""
        if simulation:
            reason = "simulation mode: destructive action not executed"
        elif error:
            reason = error
        elif signal.notes:
            reason = "; ".join(signal.notes)
        if status == "adapted":
            reason = "resistance handled with a reduced profile"
        reason_code = ""
        if compensation_result is not None:
            reason_code = str(getattr(compensation_result, "reason_code", "") or "")
            if getattr(compensation_result, "failed", False):
                comp_reason = str(
                    getattr(compensation_result, "reason", "")
                    or compensation_error
                    or "compensation failed"
                )
                if error:
                    error = f"{error}; {comp_reason}"
                else:
                    error = comp_reason
                reason = (
                    f"{reason}; {comp_reason}" if reason else comp_reason
                )
                reason_code = (
                    str(getattr(compensation_result, "reason_code", "") or "")
                    or "compensation_failed"
                )
                status = COMPENSATION_FAILED

        detection = None
        if (
            not simulation
            and self.gate is not None
            and auth.decision is not None
        ):
            observed = last_detected or signal
            feedback = ExecutionFeedback(
                success=error is None,
                latency_ms=duration_ms,
                status_code=(
                    observed.status_codes[-1]
                    if observed.status_codes
                    else None
                ),
                waf_detected=observed.waf_detected,
                connection_reset=observed.connection_reset,
                error=error or observed.error,
            )
            detection = self.gate.record_feedback(auth.decision, feedback)

        result = ActionResult(
            action_id=spec.action_id,
            status=status,
            findings_before=len(before),
            findings_after=len(after),
            new_findings=len(new_keys),
            duration_ms=duration_ms,
            error=error,
            reason=reason,
            decision=auth.decision,
            attempts=attempts,
            mode=getattr(getattr(current, "mode", None), "value", ""),
            impact_class=getattr(getattr(current, "impact_class", None), "value", ""),
            resistance=(
                last_detected.to_dict()
                if last_detected is not None
                else (signal.to_dict() if signal.detected else None)
            ),
            directive=(
                current.to_dict()
                if current is not None and hasattr(current, "to_dict")
                else None
            ),
            detection=detection,
            compensation=compensation_result,
            reason_code=reason_code,
        )
        failure = self._journal_finish(
            spec,
            decision_event,
            result,
            status=self._settlement_status(result),
            tier=tier,
            decision=decision_text,
            details=engagement_details or None,
            plan=plan,
        )
        return failure or result
