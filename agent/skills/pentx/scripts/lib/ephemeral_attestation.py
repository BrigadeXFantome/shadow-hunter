#!/usr/bin/env python3
"""Two-signal ephemeral lab attestation for ADR-0002 and ADR-0004.

Tier 3 actions on an ephemeral root require two independent signals:

1. the signed mandate declares the matched root with ``ephemeral: true``; and
2. a machine label/tag, a DNS TXT record, or an HTTP response header attests
   the target.  Network attestations must include the mandate nonce; the
   machine attestation may also bind ``pentx.nonce`` and is rejected if that
   binding is present and does not match.

Readers are injected so verification stays deterministic and offline in tests
and the resolver never performs unsolicited network I/O by itself.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


ATTESTATION_VERSION = "1"
AUTO_APPROVED_LABEL = "Auto-Approved-Ephemeral"
DEFAULT_ATTESTATION_TTL_SECONDS = 300.0
MACHINE_EPHEMERAL_LABEL = "pentx.ephemeral"
MACHINE_NONCE_LABELS = frozenset(
    {
        "pentx.nonce",
        "pentx.mandate_nonce",
        "pentx.mandate-nonce",
        "pentx.ephemeral_nonce",
        "pentx.ephemeral-nonce",
    }
)
_MACHINE_TRUTHY = frozenset({"true", "1", "yes", "on"})
_MACHINE_FALSY = frozenset({"false", "0", "no", "off", "none", ""})
_DNS_PREFIXES = (
    "pentx-ephemeral=",
    "pentx_ephemeral=",
    "pentx-attestation=",
    "pentx_attestation=",
    "pentx-nonce=",
    "pentx_ephemeral_nonce=",
    "pentx-ephemeral-nonce=",
    "nonce=",
)
_HTTP_NONCE_HEADERS = (
    "x-pentx-ephemeral-nonce",
    "x-pentx-attestation-nonce",
    "x-pentx-nonce",
    "x-pentx-ephemeral",
    "x-pentx-attestation",
)
_HTTP_PREFIXES = (
    "pentx-ephemeral=",
    "pentx-attestation=",
    "nonce=",
)
_UNSET = object()


def _constant_equal(left: Any, right: Any) -> bool:
    return hmac.compare_digest(str(left), str(right))


def _as_utc(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        parsed = value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):
            return None
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _mandate_field(mandate: Any, key: str, default: Any = None) -> Any:
    if mandate is None:
        return default
    if isinstance(mandate, Mapping):
        return mandate.get(key, default)
    return getattr(mandate, key, default)


def _canonical_target(value: Any) -> str:
    try:
        from scope_resolver import canonical_host

        canonical = canonical_host(value)
        if canonical:
            return canonical
    except Exception:
        pass
    return str(value or "").strip().lower()


def _coerce_tier(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 3 else None
    if isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
        return number if 0 <= number <= 3 else None
    return None


def _coerce_ttl(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number <= 0.0:
        return None
    return number


@dataclass
class AttestationResult:
    """Result of verifying ephemeral attestation signals."""

    verified: bool
    reason_code: str
    reason: str
    required: bool = True
    label: str = ""
    mandate_id: str = ""
    nonce: str = ""
    target: str = ""
    tier: Optional[int] = None
    signals: List[Dict[str, Any]] = field(default_factory=list)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    issued_at: str = ""
    expires_at: str = ""
    mandate_expires_at: str = ""
    ttl_seconds: float = 0.0
    version: str = ATTESTATION_VERSION

    @property
    def allowed(self) -> bool:
        return self.verified

    @property
    def ok(self) -> bool:
        return self.verified

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "verified": bool(self.verified),
            "allowed": bool(self.verified),
            "required": bool(self.required),
            "label": self.label,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "mandate_id": self.mandate_id,
            "nonce": self.nonce,
            "target": self.target,
            "tier": self.tier,
            "signal_count": len(self.signals),
            "signals": list(self.signals),
            "evidence": list(self.evidence),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "mandate_expires_at": self.mandate_expires_at,
            "ttl_seconds": self.ttl_seconds,
        }


EphemeralAttestation = AttestationResult
AttestationDecision = AttestationResult


def _failure(
    reason_code: str,
    reason: str,
    *,
    mandate_id: str = "",
    nonce: str = "",
    target: str = "",
    tier: Optional[int] = None,
    required: bool = True,
    signals: Optional[Sequence[Mapping[str, Any]]] = None,
    evidence: Optional[Sequence[Mapping[str, Any]]] = None,
    issued_at: str = "",
    mandate_expires_at: str = "",
    ttl_seconds: float = 0.0,
) -> AttestationResult:
    return AttestationResult(
        verified=False,
        reason_code=reason_code,
        reason=reason,
        required=required,
        label="",
        mandate_id=mandate_id,
        nonce=nonce,
        target=target,
        tier=tier,
        signals=[dict(item) for item in (signals or [])],
        evidence=[dict(item) for item in (evidence or [])],
        issued_at=issued_at,
        expires_at="",
        mandate_expires_at=mandate_expires_at,
        ttl_seconds=ttl_seconds,
    )


def _parse_tags(raw: Any) -> Optional[Dict[str, str]]:
    if isinstance(raw, Mapping):
        return {
            str(key).strip(): "" if value is None else str(value).strip()
            for key, value in raw.items()
        }
    tokens: List[str] = []
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(raw, str):
        tokens = [
            piece.strip()
            for piece in raw.replace(";", ",").replace("\n", ",").split(",")
            if piece.strip()
        ]
    elif isinstance(raw, Iterable):
        for item in raw:
            if isinstance(item, bytes):
                try:
                    item = item.decode("utf-8")
                except UnicodeDecodeError:
                    return None
            if not isinstance(item, str):
                return None
            tokens.extend(
                piece.strip()
                for piece in item.replace(";", ",").replace("\n", ",").split(",")
                if piece.strip()
            )
    else:
        return None
    parsed: Dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            if token.lower() in {"pentx.ephemeral", "pentx_ephemeral"}:
                parsed[token.lower()] = "true"
                continue
            return None
        key, value = token.split("=", 1)
        parsed[key.strip().lower()] = value.strip()
    return parsed


def _machine_truth(
    value: Any,
    nonce: str,
) -> Tuple[Optional[bool], bool, str]:
    """Return (is_ephemeral, nonce_bound, reason)."""

    if isinstance(value, bool):
        return value, False, ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) == 1.0, False, ""
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return None, False, "machine label is not valid UTF-8"
    if isinstance(value, str):
        text = value.strip().strip('"').strip("'")
        lower = text.lower()
        if lower in _MACHINE_TRUTHY:
            return True, False, ""
        if lower in _MACHINE_FALSY:
            return False, False, ""
        if nonce and _constant_equal(text, nonce):
            return True, True, ""
        for separator in (":", "="):
            if separator in text:
                head, tail = text.split(separator, 1)
                if head.strip().lower() in {
                    "true",
                    "pentx.ephemeral",
                    "ephemeral",
                }:
                    return (
                        _constant_equal(tail.strip(), nonce),
                        True,
                        "machine label nonce does not match mandate nonce",
                    )
        return None, False, "machine ephemeral value is not a boolean or nonce"
    return None, False, "unsupported machine label value"


def parse_machine_attestation(
    raw: Any,
    nonce: str = "",
) -> Tuple[str, Optional[Dict[str, Any]], str]:
    """Parse machine labels/tags into ``(state, evidence, reason)``."""

    if raw is None:
        return "missing", None, ""
    labels = _parse_tags(raw)
    if labels is None:
        state, bound, reason = _machine_truth(raw, nonce)
        if state is True:
            return (
                "valid",
                {
                    "type": "machine",
                    "label": MACHINE_EPHEMERAL_LABEL,
                    "value": "true",
                    "nonce_bound": bound,
                },
                "",
            )
        if state is False:
            return "invalid", None, reason or "machine attestation is false"
        return "invalid", None, reason or "machine attestation is malformed"

    by_lower = {str(key).strip().lower(): value for key, value in labels.items()}
    if MACHINE_EPHEMERAL_LABEL not in by_lower:
        return "missing", None, ""
    state, bound, reason = _machine_truth(
        by_lower[MACHINE_EPHEMERAL_LABEL], nonce
    )
    if state is not True:
        return "invalid", None, reason or "machine ephemeral label is false"
    for key in MACHINE_NONCE_LABELS:
        if key not in by_lower:
            continue
        candidate = str(by_lower[key]).strip().strip('"').strip("'")
        if not candidate or not _constant_equal(candidate, nonce):
            return "invalid", None, "machine label nonce does not match mandate nonce"
        bound = True
    evidence: Dict[str, Any] = {
        "type": "machine",
        "label": MACHINE_EPHEMERAL_LABEL,
        "value": "true",
        "nonce_bound": bound,
    }
    if not bound:
        evidence["note"] = "local container label without nonce binding"
    return "valid", evidence, ""


def parse_dns_txt_attestation(
    raw: Any,
    nonce: str = "",
) -> Tuple[str, Optional[Dict[str, Any]], str]:
    """Parse DNS TXT records containing the mandate nonce."""

    if raw is None:
        return "missing", None, ""
    if isinstance(raw, Mapping):
        selected = None
        for key in ("records", "txt", "values", "answers"):
            if key in raw:
                selected = raw[key]
                break
        if selected is not None:
            raw = selected
    if isinstance(raw, (str, bytes)):
        records: List[Any] = [raw]
    elif isinstance(raw, Iterable):
        records = list(raw)
    else:
        return "invalid", None, "unsupported DNS TXT attestation shape"
    candidate_seen = False
    invalid_reason = ""
    for record in records:
        if isinstance(record, bytes):
            try:
                record = record.decode("utf-8")
            except UnicodeDecodeError:
                return "invalid", None, "DNS TXT record is not valid UTF-8"
        if not isinstance(record, str):
            return "invalid", None, "DNS TXT record is not a string"
        text = record.strip().strip('"').strip("'").strip()
        if not text:
            continue
        if nonce and _constant_equal(text, nonce):
            return (
                "valid",
                {"type": "dns_txt", "nonce_bound": True},
                "",
            )
        lower = text.lower()
        for prefix in _DNS_PREFIXES:
            if lower.startswith(prefix):
                candidate_seen = True
                candidate = text[len(prefix):].strip().strip('"').strip("'")
                if nonce and _constant_equal(candidate, nonce):
                    return (
                        "valid",
                        {"type": "dns_txt", "nonce_bound": True},
                        "",
                    )
                invalid_reason = "DNS TXT nonce does not match mandate nonce"
                break
        else:
            if ";" in text:
                parts = [part.strip() for part in text.split(";") if part.strip()]
                for part in parts:
                    if "=" not in part:
                        continue
                    key, value = part.split("=", 1)
                    key_lower = key.strip().lower()
                    if key_lower not in {
                        "nonce",
                        "pentx-ephemeral",
                        "pentx-attestation",
                        "pentx-nonce",
                    }:
                        continue
                    candidate_seen = True
                    candidate = value.strip().strip('"').strip("'")
                    if nonce and _constant_equal(candidate, nonce):
                        return (
                            "valid",
                            {"type": "dns_txt", "nonce_bound": True},
                            "",
                        )
                    invalid_reason = "DNS TXT nonce does not match mandate nonce"
    if invalid_reason:
        return "invalid", None, invalid_reason
    if candidate_seen:
        return "invalid", None, "DNS TXT nonce does not match mandate nonce"
    return "missing", None, ""


def parse_http_header_attestation(
    raw: Any,
    nonce: str = "",
) -> Tuple[str, Optional[Dict[str, Any]], str]:
    """Parse HTTP response headers containing the mandate nonce."""

    if raw is None:
        return "missing", None, ""
    headers = getattr(raw, "headers", raw)
    if isinstance(headers, Mapping) and "headers" in headers:
        nested = headers.get("headers")
        if isinstance(nested, Mapping):
            headers = nested
    if not isinstance(headers, Mapping):
        return "invalid", None, "unsupported HTTP header attestation shape"
    relevant: List[Tuple[str, Any]] = []
    for key, value in headers.items():
        name = str(key).strip().lower()
        if name in _HTTP_NONCE_HEADERS:
            relevant.append((name, value))
    if not relevant:
        return "missing", None, ""
    for name, values in relevant:
        if isinstance(values, (str, bytes)):
            items: List[Any] = [values]
        elif isinstance(values, Iterable):
            items = list(values)
        else:
            return "invalid", None, "HTTP attestation header value is malformed"
        for value in items:
            if isinstance(value, bytes):
                try:
                    value = value.decode("utf-8")
                except UnicodeDecodeError:
                    return "invalid", None, "HTTP header is not valid UTF-8"
            if not isinstance(value, str):
                return "invalid", None, "HTTP attestation header is not a string"
            text = value.strip().strip('"').strip("'").strip()
            if nonce and _constant_equal(text, nonce):
                return (
                    "valid",
                    {
                        "type": "http_header",
                        "header": name,
                        "nonce_bound": True,
                    },
                    "",
                )
            lower = text.lower()
            for prefix in _HTTP_PREFIXES:
                if lower.startswith(prefix):
                    candidate = text[len(prefix):].strip().strip('"').strip("'")
                    if nonce and _constant_equal(candidate, nonce):
                        return (
                            "valid",
                            {
                                "type": "http_header",
                                "header": name,
                                "nonce_bound": True,
                            },
                            "",
                        )
    return (
        "invalid",
        None,
        "HTTP attestation header nonce does not match mandate nonce",
    )


def _find_ephemeral_root(
    mandate: Any,
    target: Any,
) -> Tuple[bool, str]:
    raw_roots = _mandate_field(mandate, "scope_roots", [])
    if isinstance(raw_roots, (str, Mapping)):
        raw_roots = [raw_roots]
    if not isinstance(raw_roots, Iterable):
        return False, ""
    canonical = _canonical_target(target)
    if not canonical:
        return False, ""
    try:
        from scope_resolver import ScopeRoot, _parse_ip, _root_matches

        ip_target = _parse_ip(canonical)
        for item in raw_roots:
            if not isinstance(item, Mapping) or item.get("ephemeral") is not True:
                continue
            try:
                root = ScopeRoot.parse(item)
            except Exception:
                continue
            if root.ephemeral and _root_matches(canonical, ip_target, root.value):
                return True, root.value
    except Exception:
        return False, ""
    return False, ""


def _reader_value(
    explicit: Any,
    reader: Optional[Callable[[str], Any]],
    canonical: str,
) -> Tuple[Any, str]:
    if explicit is not _UNSET:
        return explicit, ""
    if reader is None:
        return None, ""
    try:
        return reader(canonical), ""
    except Exception as exc:
        return None, f"reader failed: {type(exc).__name__}"


class EphemeralAttestationVerifier:
    """Verify two independent ephemeral attestation signals."""

    def __init__(
        self,
        *,
        machine_reader: Optional[Callable[[str], Any]] = None,
        dns_txt_reader: Optional[Callable[[str], Any]] = None,
        http_header_reader: Optional[Callable[[str], Any]] = None,
        ttl_seconds: float = DEFAULT_ATTESTATION_TTL_SECONDS,
        clock: Optional[Callable[[], Any]] = None,
    ):
        self.machine_reader = machine_reader
        self.dns_txt_reader = dns_txt_reader
        self.http_header_reader = http_header_reader
        self.ttl_seconds = ttl_seconds
        self.clock = clock or time.time
        self._issued_expiries: Dict[str, float] = {}

    def verify(
        self,
        target: Any,
        mandate: Any = None,
        *,
        tier: Any = 3,
        ephemeral_declared: Optional[bool] = None,
        matched_root: str = "",
        now: Any = None,
        ttl_seconds: Any = None,
        machine: Any = _UNSET,
        dns_txt: Any = _UNSET,
        http_header: Any = _UNSET,
    ) -> AttestationResult:
        canonical = _canonical_target(target)
        normalized_tier = _coerce_tier(tier)
        if normalized_tier is None:
            return _failure(
                "attestation_invalid",
                f"invalid action tier {tier!r}",
                target=canonical,
                tier=tier if isinstance(tier, int) else None,
            )
        mandate_id = ""
        nonce = ""
        if mandate is not None:
            raw_id = _mandate_field(mandate, "mandate_id", "")
            raw_nonce = _mandate_field(mandate, "nonce", "")
            mandate_id = raw_id.strip() if isinstance(raw_id, str) else ""
            nonce = raw_nonce.strip() if isinstance(raw_nonce, str) else ""

        if normalized_tier < 3:
            return AttestationResult(
                verified=True,
                required=False,
                reason_code="attestation_not_required",
                reason="ephemeral attestation is only required for Tier 3",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
            )

        if mandate is None:
            return _failure(
                "attestation_missing",
                "signed mandate is required for ephemeral attestation",
                target=canonical,
                tier=normalized_tier,
            )
        if not mandate_id or not nonce:
            return _failure(
                "attestation_invalid",
                "mandate_id and nonce are required for ephemeral attestation",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
            )
        raw_expiry = _mandate_field(mandate, "expires_at")
        mandate_expiry = _as_utc(raw_expiry)
        if mandate_expiry is None:
            return _failure(
                "attestation_invalid",
                "mandate expires_at is missing or invalid",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
            )
        if ephemeral_declared is None:
            declared, declared_root = _find_ephemeral_root(mandate, canonical)
        else:
            declared = bool(ephemeral_declared)
            declared_root = str(matched_root or "")
        if not declared:
            return _failure(
                "attestation_missing",
                "ephemeral root declaration in the mandate is missing",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                mandate_expires_at=_format_utc(mandate_expiry),
            )

        if now is None:
            raw_now = self.clock()
        else:
            raw_now = now
        now_dt = _as_utc(raw_now)
        if now_dt is None:
            return _failure(
                "attestation_invalid",
                "current time is invalid",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                mandate_expires_at=_format_utc(mandate_expiry),
            )
        now_ts = now_dt.timestamp()
        mandate_expiry_ts = mandate_expiry.timestamp()
        if now_ts >= mandate_expiry_ts:
            return _failure(
                "attestation_invalid",
                "attestation expired with the mandate",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                issued_at=_format_utc(now_dt),
                mandate_expires_at=_format_utc(mandate_expiry),
            )
        selected_ttl = (
            self.ttl_seconds if ttl_seconds is None else ttl_seconds
        )
        ttl = _coerce_ttl(selected_ttl)
        if ttl is None:
            return _failure(
                "attestation_invalid",
                "attestation ttl_seconds must be a positive finite number",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                issued_at=_format_utc(now_dt),
                mandate_expires_at=_format_utc(mandate_expiry),
            )
        expiry_ts = min(now_ts + ttl, mandate_expiry_ts)
        try:
            expires_at = _format_utc(
                datetime.fromtimestamp(expiry_ts, tz=timezone.utc)
            )
        except (OverflowError, OSError, ValueError):
            return _failure(
                "attestation_invalid",
                "attestation expiry is out of range",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                issued_at=_format_utc(now_dt),
                mandate_expires_at=_format_utc(mandate_expiry),
            )

        machine_value, machine_error = _reader_value(
            machine, self.machine_reader, canonical
        )
        dns_value, dns_error = _reader_value(
            dns_txt, self.dns_txt_reader, canonical
        )
        header_value, header_error = _reader_value(
            http_header, self.http_header_reader, canonical
        )
        channels = (
            (
                "machine",
                parse_machine_attestation(machine_value, nonce),
                machine_error,
            ),
            (
                "dns_txt",
                parse_dns_txt_attestation(dns_value, nonce),
                dns_error,
            ),
            (
                "http_header",
                parse_http_header_attestation(header_value, nonce),
                header_error,
            ),
        )
        valid_evidence: List[Dict[str, Any]] = []
        invalid_reasons: List[str] = []
        reader_errors: List[str] = []
        for name, (state, evidence, reason), reader_error in channels:
            if reader_error:
                reader_errors.append(f"{name}: {reader_error}")
                continue
            if state == "valid" and evidence is not None:
                valid_evidence.append(evidence)
            elif state == "invalid":
                invalid_reasons.append(f"{name}: {reason or 'invalid attestation'}")
        declaration_signal = {
            "type": "mandate_declaration",
            "mandate_id": mandate_id,
            "nonce": nonce,
            "ephemeral": True,
            "matched_root": declared_root,
        }
        if invalid_reasons:
            return _failure(
                "attestation_invalid",
                "; ".join(invalid_reasons),
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                signals=[],
                evidence=valid_evidence,
                issued_at=_format_utc(now_dt),
                mandate_expires_at=_format_utc(mandate_expiry),
                ttl_seconds=ttl,
            )
        if not valid_evidence:
            reason = "no machine label, DNS TXT record, or HTTP header attestation was found"
            if reader_errors:
                reason = f"{reason} ({'; '.join(reader_errors)})"
            return _failure(
                "attestation_missing",
                reason,
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                signals=[declaration_signal],
                issued_at=_format_utc(now_dt),
                mandate_expires_at=_format_utc(mandate_expiry),
                ttl_seconds=ttl,
            )
        signals = [declaration_signal] + [
            {"type": item.get("type", "external"), "evidence": dict(item)}
            for item in valid_evidence
        ]
        cache_key = hashlib.sha256(
            (
                canonical
                + "|"
                + nonce
                + "|"
                + json.dumps(valid_evidence, sort_keys=True, default=str)
            ).encode("utf-8")
        ).hexdigest()
        prior_expiry = self._issued_expiries.get(cache_key)
        if prior_expiry is not None:
            if now_ts >= prior_expiry:
                return _failure(
                    "attestation_invalid",
                    "attestation TTL expired",
                    mandate_id=mandate_id,
                    nonce=nonce,
                    target=canonical,
                    tier=normalized_tier,
                    signals=signals,
                    evidence=valid_evidence,
                    issued_at=_format_utc(now_dt),
                    mandate_expires_at=_format_utc(mandate_expiry),
                    ttl_seconds=ttl,
                )
            if prior_expiry < expiry_ts:
                expiry_ts = prior_expiry
        else:
            self._issued_expiries[cache_key] = expiry_ts
            if len(self._issued_expiries) > 1024:
                oldest = next(iter(self._issued_expiries))
                self._issued_expiries.pop(oldest, None)
        try:
            expires_at = _format_utc(
                datetime.fromtimestamp(expiry_ts, tz=timezone.utc)
            )
        except (OverflowError, OSError, ValueError):
            return _failure(
                "attestation_invalid",
                "attestation expiry is out of range",
                mandate_id=mandate_id,
                nonce=nonce,
                target=canonical,
                tier=normalized_tier,
                issued_at=_format_utc(now_dt),
                mandate_expires_at=_format_utc(mandate_expiry),
                ttl_seconds=ttl,
            )
        return AttestationResult(
            verified=True,
            reason_code="attestation_verified",
            reason="two ephemeral attestation signals verified",
            required=True,
            label=AUTO_APPROVED_LABEL,
            mandate_id=mandate_id,
            nonce=nonce,
            target=canonical,
            tier=normalized_tier,
            signals=signals,
            evidence=valid_evidence,
            issued_at=_format_utc(now_dt),
            expires_at=expires_at,
            mandate_expires_at=_format_utc(mandate_expiry),
            ttl_seconds=ttl,
        )


AttestationVerifier = EphemeralAttestationVerifier


def verify_ephemeral_attestation(
    target: Any,
    mandate: Any = None,
    *,
    tier: Any = 3,
    ephemeral_declared: Optional[bool] = None,
    matched_root: str = "",
    now: Any = None,
    ttl_seconds: Any = None,
    machine: Any = _UNSET,
    dns_txt: Any = _UNSET,
    http_header: Any = _UNSET,
    machine_reader: Optional[Callable[[str], Any]] = None,
    dns_txt_reader: Optional[Callable[[str], Any]] = None,
    http_header_reader: Optional[Callable[[str], Any]] = None,
    clock: Optional[Callable[[], Any]] = None,
) -> AttestationResult:
    verifier = EphemeralAttestationVerifier(
        machine_reader=machine_reader,
        dns_txt_reader=dns_txt_reader,
        http_header_reader=http_header_reader,
        ttl_seconds=(
            DEFAULT_ATTESTATION_TTL_SECONDS
            if ttl_seconds is None
            else ttl_seconds
        ),
        clock=clock,
    )
    return verifier.verify(
        target,
        mandate,
        tier=tier,
        ephemeral_declared=ephemeral_declared,
        matched_root=matched_root,
        now=now,
        ttl_seconds=ttl_seconds,
        machine=machine,
        dns_txt=dns_txt,
        http_header=http_header,
    )


attest_ephemeral = verify_ephemeral_attestation
verify_ephemeral = verify_ephemeral_attestation
parse_machine_label = parse_machine_attestation
parse_dns_txt = parse_dns_txt_attestation
parse_http_header = parse_http_header_attestation
