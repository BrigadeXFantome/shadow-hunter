#!/usr/bin/env python3
"""Dynamic mandate evolution: proposals, authorization, and re-signed amendments.

Amendments let the operator expand or adapt a signed mandate based on the
mission objective, observed target behaviour, and discovered cartography.
Every applied amendment produces a new canonical mandate payload signed with a
fresh nonce; the amendment diff and decision are kept in the signed history.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union
from urllib.parse import urlparse

from mandate import (
    AMENDMENT_TYPES,
    MandateMalformed,
    canonical_json,
    load_key,
    load_mandate,
    mandate_to_payload,
    resolve_mandate_path,
    save_mandate,
    sign_mandate,
    validate_mandate_payload,
    verify_mandate,
)
from scope_resolver import ScopeResolutionError, ScopeRoot, canonical_host

AMENDMENT_STORE_PERMISSIONS = 0o600


def _utc_now(now: Optional[Union[str, datetime]] = None) -> str:
    if now is None:
        value = datetime.now(timezone.utc)
    elif isinstance(now, datetime):
        value = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        value = value.astimezone(timezone.utc)
    else:
        return str(now)
    return value.isoformat().replace("+00:00", "Z")


def _mapping(mandate: Any) -> Dict[str, Any]:
    return copy.deepcopy(mandate_to_payload(mandate))


def _roots(payload: Mapping[str, Any]) -> List[Dict[str, Any]]:
    roots = payload.get("scope_roots", [])
    return [dict(item) for item in roots] if isinstance(roots, list) else []


def _root_values(payload: Mapping[str, Any]) -> List[str]:
    values: List[str] = []
    for item in _roots(payload):
        raw = item.get("value") if isinstance(item, Mapping) else item
        if raw is not None:
            values.append(str(raw))
    return values


def _exclusion_values(payload: Mapping[str, Any]) -> List[str]:
    values: List[str] = []
    for item in payload.get("scope_exclusions", []) or []:
        raw = item.get("value") if isinstance(item, Mapping) else item
        if raw is not None:
            values.append(str(raw))
    return values


def _canonical_root(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        raise MandateMalformed("scope root must not be empty")
    if "://" in text:
        parsed = urlparse(text)
        text = parsed.hostname or ""
    try:
        return ScopeRoot.parse({"value": text, "mode": "active"}).value
    except ScopeResolutionError as exc:
        raise MandateMalformed(str(exc)) from exc


def _new_amendment(
    amendment_type: str,
    diff: Dict[str, Any],
    justification: str,
    *,
    target: str = "",
    evidence: Optional[Mapping[str, Any]] = None,
    now: Optional[Union[str, datetime]] = None,
    proposed_by: str = "agent",
) -> Dict[str, Any]:
    if amendment_type not in AMENDMENT_TYPES:
        raise MandateMalformed(f"unsupported amendment type: {amendment_type}")
    text = str(justification or "").strip()
    if not text:
        raise MandateMalformed("amendment justification must not be empty")
    record: Dict[str, Any] = {
        "amendment_id": f"amd_{secrets.token_hex(8)}",
        "type": amendment_type,
        "status": "proposed",
        "target": str(target),
        "justification": text,
        "diff": copy.deepcopy(diff),
        "evidence": copy.deepcopy(dict(evidence or {})),
        "proposed_at": _utc_now(now),
        "proposed_by": proposed_by,
        "decided_at": "",
        "decided_by": "",
        "reason": "",
    }
    return record


def propose_scope_extension(
    mandate: Any,
    value: Any,
    *,
    mode: str = "active",
    ephemeral: bool = False,
    justification: str,
    notes: str = "",
    evidence: Optional[Mapping[str, Any]] = None,
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, Any]:
    """Create a scope-extension (or ephemeral-addition) amendment proposal."""

    payload = _mapping(mandate)
    canonical = _canonical_root(value)
    existing = {_canonical_root(item) for item in _root_values(payload)}
    if canonical in existing:
        raise MandateMalformed(f"scope root {canonical!r} is already authorized")
    excluded = {_canonical_root(item) for item in _exclusion_values(payload)}
    if canonical in excluded:
        raise MandateMalformed(f"scope root {canonical!r} is explicitly excluded")
    if ephemeral:
        mode = "active"
    try:
        root = ScopeRoot.parse(
            {
                "value": canonical,
                "mode": mode,
                "ephemeral": bool(ephemeral),
                "notes": str(notes or ""),
            },
            default_mode=mode,
        )
    except ScopeResolutionError as exc:
        raise MandateMalformed(str(exc)) from exc
    amendment_type = "ephemeral_addition" if root.ephemeral else "scope_extension"
    diff = {"scope_roots": {"add": [root.to_dict()]}}
    return _new_amendment(
        amendment_type,
        diff,
        justification,
        target=root.value,
        evidence=evidence,
        now=now,
    )


def propose_tier_escalation(
    mandate: Any,
    max_tier: int,
    *,
    justification: str,
    target: str = "",
    evidence: Optional[Mapping[str, Any]] = None,
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, Any]:
    """Propose raising the mandate's maximum authorized tier."""

    payload = _mapping(mandate)
    current = int(payload.get("tier_limits", {}).get("max_tier", 0))
    if isinstance(max_tier, bool):
        raise MandateMalformed("max_tier must be an integer")
    try:
        requested = int(max_tier)
    except (TypeError, ValueError) as exc:
        raise MandateMalformed("max_tier must be an integer") from exc
    if requested < 0 or requested > 3:
        raise MandateMalformed("max_tier must be between 0 and 3")
    if requested <= current:
        raise MandateMalformed(
            f"tier escalation must exceed current max_tier {current}"
        )
    diff = {
        "tier_limits": {
            "max_tier": {"from": current, "to": requested}
        }
    }
    return _new_amendment(
        "tier_escalation",
        diff,
        justification,
        target=target,
        evidence=evidence,
        now=now,
    )


def propose_budget_adjustment(
    mandate: Any,
    *,
    requests: Optional[int] = None,
    concurrency: Optional[int] = None,
    detection_score_max: Optional[float] = None,
    justification: str,
    target: str = "",
    evidence: Optional[Mapping[str, Any]] = None,
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, Any]:
    """Propose changing one or more budget limits."""

    payload = _mapping(mandate)
    budget = dict(payload.get("budget", {}))
    changes: Dict[str, Any] = {}
    updates: Dict[str, Any] = {}
    for key, raw in (
        ("requests", requests),
        ("concurrency", concurrency),
        ("detection_score_max", detection_score_max),
    ):
        if raw is None:
            continue
        if key == "detection_score_max":
            if isinstance(raw, bool):
                raise MandateMalformed("detection_score_max must be a number in [0, 1]")
            try:
                new_value: Any = float(raw)
            except (TypeError, ValueError) as exc:
                raise MandateMalformed(
                    "detection_score_max must be a number in [0, 1]"
                ) from exc
            if new_value < 0.0 or new_value > 1.0:
                raise MandateMalformed("detection_score_max must be between 0 and 1")
        else:
            if isinstance(raw, bool):
                raise MandateMalformed(f"{key} must be a positive integer")
            try:
                new_value = int(raw)
            except (TypeError, ValueError) as exc:
                raise MandateMalformed(f"{key} must be a positive integer") from exc
            if new_value < 1:
                raise MandateMalformed(f"{key} must be >= 1")
        old_value = budget.get(key)
        if new_value == old_value:
            continue
        changes[key] = {"from": old_value, "to": new_value}
        updates[key] = new_value
    if not changes:
        raise MandateMalformed("budget adjustment must change at least one value")
    return _new_amendment(
        "budget_adjustment",
        {"budget": changes},
        justification,
        target=target,
        evidence=evidence,
        now=now,
    )


def propose_scope_exclusion(
    mandate: Any,
    value: Any,
    *,
    reason: str = "",
    justification: Optional[str] = None,
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, Any]:
    """Propose adding an explicit exclusion (narrowing is always safe)."""

    payload = _mapping(mandate)
    canonical = _canonical_root(value)
    if canonical in {_canonical_root(item) for item in _exclusion_values(payload)}:
        raise MandateMalformed(f"scope exclusion {canonical!r} already exists")
    diff = {"scope_exclusions": {"add": [canonical]}}
    return _new_amendment(
        "scope_exclusion",
        diff,
        justification or f"Exclude {canonical}: {reason or 'operator decision'}",
        target=canonical,
        now=now,
    )


def propose_from_discovery(
    mandate: Any,
    observations: Iterable[Any],
    *,
    now: Optional[Union[str, datetime]] = None,
    max_proposals: int = 10,
    source: str = "discovery",
) -> List[Dict[str, Any]]:
    """Turn discovered cartography/behaviour observations into proposals.

    Each observation may be a mapping with ``host``/``value``/``url``/``target``
    and optional ``justification``/``reason``/``mode``/``ephemeral``/``evidence``.
    Duplicates, already-authorized roots, and excluded roots are skipped.
    """

    payload = _mapping(mandate)
    existing = {_canonical_root(item) for item in _root_values(payload)}
    excluded = {_canonical_root(item) for item in _exclusion_values(payload)}
    seen = set(existing) | set(excluded)
    proposals: List[Dict[str, Any]] = []
    for raw in observations or []:
        if len(proposals) >= max(0, int(max_proposals)):
            break
        if isinstance(raw, str):
            observation: Mapping[str, Any] = {"host": raw}
        elif isinstance(raw, Mapping):
            observation = raw
        else:
            continue
        candidate = (
            observation.get("host")
            or observation.get("value")
            or observation.get("root")
            or observation.get("url")
            or observation.get("target")
        )
        if not candidate:
            continue
        try:
            canonical = _canonical_root(candidate)
        except MandateMalformed:
            continue
        if canonical in seen:
            continue
        seen.add(canonical)
        mode = str(observation.get("mode") or "active")
        ephemeral = bool(observation.get("ephemeral", False))
        reason = str(
            observation.get("justification")
            or observation.get("reason")
            or f"Discovered {canonical} during {source}; necessary to pursue the authorized objective."
        )
        evidence = observation.get("evidence")
        try:
            proposal = propose_scope_extension(
                payload,
                canonical,
                mode=mode,
                ephemeral=ephemeral,
                justification=reason,
                notes=str(observation.get("notes") or ""),
                evidence=evidence if isinstance(evidence, Mapping) else {"source": source},
                now=now,
            )
        except MandateMalformed:
            continue
        proposals.append(proposal)
    return proposals


def _within_root(candidate: str, existing_root: str) -> bool:
    candidate = _canonical_root(candidate)
    existing_root = _canonical_root(existing_root)
    try:
        candidate_net = ipaddress.ip_network(candidate, strict=False)
        existing_net = ipaddress.ip_network(existing_root, strict=False)
        return candidate_net.subnet_of(existing_net)  # type: ignore[arg-type]
    except ValueError:
        pass
    try:
        candidate_ip = ipaddress.ip_address(candidate)
        existing_ip = ipaddress.ip_address(existing_root)
        return candidate_ip == existing_ip
    except ValueError:
        pass
    return (
        candidate == existing_root
        or candidate.endswith("." + existing_root)
        or existing_root.startswith("*.")
        and candidate.endswith(existing_root[1:])
    )


def auto_approval_decision(mandate: Any, amendment: Mapping[str, Any]) -> Tuple[bool, str]:
    """Return whether the mandate pre-authorizes auto-applying an amendment."""

    payload = _mapping(mandate)
    autonomy = payload.get("autonomy") or {}
    if not isinstance(autonomy, Mapping):
        autonomy = {}
    mode = str(autonomy.get("mode") or "co_pilot")
    if mode != "auto_pilot":
        return False, "operator approval required in co_pilot mode"
    flags = autonomy.get("auto_approval") or {}
    if not isinstance(flags, Mapping):
        flags = {}
    diff = amendment.get("diff")
    if not isinstance(diff, Mapping):
        return False, "amendment diff is missing"
    amendment_type = str(amendment.get("type") or "")
    if amendment_type == "scope_exclusion":
        return True, "scope exclusion only narrows authorization"
    if amendment_type in ("scope_extension", "ephemeral_addition"):
        if not flags.get("scope_extension_within_root", False):
            return False, "auto-approval of scope extensions is disabled"
        scope_change = diff.get("scope_roots")
        if not isinstance(scope_change, Mapping):
            return False, "scope root change is malformed"
        added = scope_change.get("add", [])
        if not isinstance(added, list):
            return False, "scope root addition is malformed"
        existing = _root_values(payload)
        excluded = {_canonical_root(item) for item in _exclusion_values(payload)}
        for raw in added:
            value = raw.get("value") if isinstance(raw, Mapping) else raw
            try:
                canonical = _canonical_root(value)
            except MandateMalformed:
                return False, "scope root addition is malformed"
            if canonical in excluded:
                return False, f"{canonical} is excluded"
            if not any(_within_root(canonical, root) for root in existing):
                return False, f"{canonical} is outside existing authorized roots"
        return True, "scope extension is within an existing authorized root"
    if amendment_type == "tier_escalation":
        if not flags.get("tier_escalation_within_max", False):
            return False, "auto-approval of tier escalation is disabled"
        tier_change = diff.get("tier_limits")
        if not isinstance(tier_change, Mapping):
            return False, "tier change is malformed"
        change = tier_change.get("max_tier")
        new_value = change.get("to") if isinstance(change, Mapping) else None
        if isinstance(new_value, bool) or not isinstance(new_value, int):
            return False, "tier change is malformed"
        if new_value < 0 or new_value > 3:
            return False, "tier escalation is out of bounds"
        return True, "tier escalation is within the authorized ceiling"
    if amendment_type == "budget_adjustment":
        if not flags.get("budget_adjustment_within_20_percent", False):
            return False, "auto-approval of budget adjustments is disabled"
        changes = diff.get("budget")
        if not isinstance(changes, Mapping):
            return False, "budget change is malformed"
        for key, change in changes.items():
            if not isinstance(change, Mapping):
                return False, f"budget change for {key} is malformed"
            old = change.get("from")
            new = change.get("to")
            if old is None or new is None:
                return False, f"budget change for {key} is malformed"
            try:
                old_num = float(old)
                new_num = float(new)
            except (TypeError, ValueError):
                return False, f"budget change for {key} is malformed"
            if new_num <= old_num:
                continue
            allowance = old_num * 1.2 if old_num > 0 else 0.2
            if new_num > allowance + 1e-9:
                return False, f"budget adjustment for {key} exceeds 20 percent"
        return True, "budget adjustment is within 20 percent"
    return False, f"unsupported amendment type: {amendment_type}"


def authorize_amendment(
    mandate: Any,
    amendment: Mapping[str, Any],
    *,
    decided_by: str = "operator",
    reason: str = "",
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, Any]:
    """Return an approved copy of an amendment."""

    record = copy.deepcopy(dict(amendment))
    if record.get("status") not in ("proposed", "approved"):
        raise MandateMalformed(
            f"amendment {record.get('amendment_id')} cannot be approved from "
            f"status {record.get('status')!r}"
        )
    record["status"] = "approved"
    record["decided_at"] = _utc_now(now)
    record["decided_by"] = str(decided_by or "operator")
    record["reason"] = str(reason or "")
    auto_ok, auto_reason = auto_approval_decision(mandate, record)
    if decided_by == "auto" and not auto_ok:
        raise MandateMalformed(f"auto-approval refused: {auto_reason}")
    return record


def reject_amendment(
    amendment: Mapping[str, Any],
    *,
    reason: str = "",
    decided_by: str = "operator",
    now: Optional[Union[str, datetime]] = None,
) -> Dict[str, Any]:
    record = copy.deepcopy(dict(amendment))
    if record.get("status") not in ("proposed", "approved"):
        raise MandateMalformed(
            f"amendment {record.get('amendment_id')} cannot be rejected from "
            f"status {record.get('status')!r}"
        )
    record["status"] = "rejected"
    record["decided_at"] = _utc_now(now)
    record["decided_by"] = str(decided_by or "operator")
    record["reason"] = str(reason or "")
    return record


def _apply_diff(payload: Dict[str, Any], diff: Mapping[str, Any]) -> None:
    if not isinstance(diff, Mapping):
        raise MandateMalformed("amendment diff must be an object")
    unknown = sorted(set(diff) - {"scope_roots", "scope_exclusions", "tier_limits", "budget"})
    if unknown:
        raise MandateMalformed(f"amendment diff has unsupported keys: {unknown}")
    if "scope_roots" in diff:
        change = diff["scope_roots"]
        if not isinstance(change, Mapping):
            raise MandateMalformed("scope_roots diff must be an object")
        added = change.get("add", [])
        if not isinstance(added, list):
            raise MandateMalformed("scope_roots.add must be a list")
        existing = {_canonical_root(item) for item in _root_values(payload)}
        excluded = {_canonical_root(item) for item in _exclusion_values(payload)}
        roots = _roots(payload)
        for raw in added:
            try:
                root = ScopeRoot.parse(raw)
            except ScopeResolutionError as exc:
                raise MandateMalformed(str(exc)) from exc
            if root.value in excluded:
                raise MandateMalformed(f"scope root {root.value!r} is excluded")
            if root.value in existing:
                raise MandateMalformed(
                    f"scope root {root.value!r} is already authorized"
                )
            existing.add(root.value)
            roots.append(root.to_dict())
        payload["scope_roots"] = roots
    if "scope_exclusions" in diff:
        change = diff["scope_exclusions"]
        if not isinstance(change, Mapping):
            raise MandateMalformed("scope_exclusions diff must be an object")
        added = change.get("add", [])
        if not isinstance(added, list):
            raise MandateMalformed("scope_exclusions.add must be a list")
        existing_values = {
            _canonical_root(item) for item in _exclusion_values(payload)
        }
        exclusions = copy.deepcopy(
            list(payload.get("scope_exclusions", []) or [])
        )
        for raw in added:
            canonical = _canonical_root(raw)
            if canonical not in existing_values:
                existing_values.add(canonical)
                if isinstance(raw, Mapping):
                    exclusion_entry = copy.deepcopy(dict(raw))
                    exclusion_entry["value"] = canonical
                    exclusions.append(exclusion_entry)
                else:
                    exclusions.append(canonical)
        payload["scope_exclusions"] = exclusions
    if "tier_limits" in diff:
        change = diff["tier_limits"]
        if not isinstance(change, Mapping) or set(change) - {"max_tier"}:
            raise MandateMalformed("tier_limits diff only supports max_tier")
        entry = change.get("max_tier")
        if not isinstance(entry, Mapping) or "to" not in entry:
            raise MandateMalformed("tier_limits.max_tier diff must include 'to'")
        new_value = entry["to"]
        if isinstance(new_value, bool) or not isinstance(new_value, int):
            raise MandateMalformed("tier_limits.max_tier must be an integer")
        if new_value < 0 or new_value > 3:
            raise MandateMalformed("tier_limits.max_tier must be between 0 and 3")
        tiers = dict(payload.get("tier_limits", {}))
        tiers["max_tier"] = new_value
        payload["tier_limits"] = tiers
    if "budget" in diff:
        change = diff["budget"]
        if not isinstance(change, Mapping):
            raise MandateMalformed("budget diff must be an object")
        budget = dict(payload.get("budget", {}))
        for key, entry in change.items():
            if key not in ("requests", "concurrency", "detection_score_max"):
                raise MandateMalformed(f"unsupported budget key: {key}")
            if not isinstance(entry, Mapping) or "to" not in entry:
                raise MandateMalformed(f"budget.{key} diff must include 'to'")
            budget[key] = entry["to"]
        payload["budget"] = budget


def apply_amendment(
    mandate: Any,
    amendment: Mapping[str, Any],
    *,
    key: Optional[Any] = None,
    key_path: Optional[Union[str, Path]] = None,
    now: Optional[Union[str, datetime]] = None,
    persist_path: Optional[Union[str, Path]] = None,
    verify_result: bool = True,
) -> Dict[str, Any]:
    """Apply an approved amendment and return a newly signed mandate payload."""

    payload = _mapping(mandate)
    validate_mandate_payload(payload)
    record = copy.deepcopy(dict(amendment))
    if record.get("status") not in ("approved", "applied"):
        raise MandateMalformed(
            f"amendment {record.get('amendment_id')} must be approved before apply"
        )
    amendment_id = str(record.get("amendment_id") or "")
    if not amendment_id:
        raise MandateMalformed("amendment_id must not be empty")
    if record.get("type") not in AMENDMENT_TYPES:
        raise MandateMalformed(f"unsupported amendment type: {record.get('type')!r}")
    history = list(payload.get("amendments", []) or [])
    if any(str(item.get("amendment_id")) == amendment_id for item in history):
        raise MandateMalformed(f"amendment {amendment_id} was already applied")
    if record.get("status") == "approved":
        record["status"] = "applied"
        record.setdefault("decided_at", _utc_now(now))
        record.setdefault("decided_by", "operator")
    _apply_diff(payload, record.get("diff", {}))
    history.append(copy.deepcopy(record))
    payload["amendments"] = history
    payload["nonce"] = secrets.token_hex(16)
    payload.pop("signature", None)
    material = key if key is not None else load_key(key_path)
    signed = sign_mandate(payload, material)
    validate_mandate_payload(signed)
    if verify_result:
        verified = verify_mandate(
            signed,
            key=material,
            now=now,
            policy_hash=signed["policy_hash"],
        )
        if verified.mandate_id != signed["mandate_id"]:
            raise MandateMalformed("amended mandate verification mismatch")
    if persist_path is not None:
        save_mandate(signed, persist_path)
    return signed


def resolve_amendments_path(
    mandate_path: Optional[Union[str, Path]] = None,
) -> Path:
    target = resolve_mandate_path(mandate_path)
    return target.with_name(target.stem + ".amendments.json")


class AmendmentStore:
    """Sidecar JSON store for proposed and decided amendment records."""

    def __init__(
        self,
        path: Optional[Union[str, Path]] = None,
        *,
        mandate_path: Optional[Union[str, Path]] = None,
    ) -> None:
        if path is None:
            self.path = resolve_amendments_path(mandate_path)
        else:
            self.path = Path(path).expanduser()

    def load(self) -> List[Dict[str, Any]]:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except (OSError, UnicodeError) as exc:
            raise MandateMalformed(f"cannot read amendment store: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise MandateMalformed(f"amendment store is not valid JSON: {exc}") from exc
        if not isinstance(data, list):
            raise MandateMalformed("amendment store must be a JSON list")
        return [dict(item) for item in data if isinstance(item, Mapping)]

    def save(self, items: Iterable[Mapping[str, Any]]) -> Path:
        data = [copy.deepcopy(dict(item)) for item in items]
        body = canonical_json(data) + b"\n"
        parent = self.path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(parent, 0o700)
        fd, tmp_name = tempfile.mkstemp(prefix=".amendments-", dir=str(parent))
        try:
            os.fchmod(fd, AMENDMENT_STORE_PERMISSIONS)
            with os.fdopen(fd, "wb") as handle:
                handle.write(body)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
            os.chmod(self.path, AMENDMENT_STORE_PERMISSIONS)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return self.path

    def add(self, amendment: Mapping[str, Any]) -> Dict[str, Any]:
        items = self.load()
        amendment_id = str(amendment.get("amendment_id") or "")
        if not amendment_id:
            raise MandateMalformed("amendment_id must not be empty")
        if any(str(item.get("amendment_id")) == amendment_id for item in items):
            raise MandateMalformed(f"amendment {amendment_id} already exists")
        record = copy.deepcopy(dict(amendment))
        items.append(record)
        self.save(items)
        return record

    def get(self, amendment_id: str) -> Optional[Dict[str, Any]]:
        for item in self.load():
            if str(item.get("amendment_id")) == str(amendment_id):
                return item
        return None

    def update(self, amendment: Mapping[str, Any]) -> Dict[str, Any]:
        amendment_id = str(amendment.get("amendment_id") or "")
        items = self.load()
        for index, item in enumerate(items):
            if str(item.get("amendment_id")) == amendment_id:
                record = copy.deepcopy(dict(amendment))
                items[index] = record
                self.save(items)
                return record
        raise MandateMalformed(f"amendment {amendment_id} not found")

    def list(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        items = self.load()
        if status is None:
            return items
        return [item for item in items if item.get("status") == status]
