#!/usr/bin/env python3
"""Bounded low-rate baseline calibration with a deterministic fallback."""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

CALIBRATION_SCHEMA_VERSION = 1
CALIBRATION_POLICY_VERSION = "1.0"
ALLOWED_CALIBRATION_METHODS = frozenset({"GET", "HEAD"})
DEFAULT_MAX_DURATION_SECONDS = 300.0
DEFAULT_CALIBRATION_RATE_LIMIT = 1.0
DEFAULT_REQUEST_TIMEOUT_SECONDS = 10.0
FALLBACK_RATE_LIMIT = 1.0
FALLBACK_CONCURRENCY = 1

_POLICY_KEYS = frozenset(
    {
        "max_duration_seconds",
        "rate_limit",
        "request_timeout_seconds",
    }
)
_PROBE_KEYS = frozenset({"url", "target", "method"})
_RESULT_KEYS = frozenset(
    {
        "schema_version",
        "state",
        "completed",
        "fallback",
        "reason",
        "cancelled",
        "timed_out",
        "rate_limit",
        "concurrency",
        "elapsed_seconds",
        "max_duration_seconds",
        "policy_version",
        "samples",
    }
)


class CalibrationError(ValueError):
    """Base error for invalid calibration policy, probes, or results."""

    reason_code = "calibration_error"

    def __init__(self, message: str, *, reason_code: Optional[str] = None) -> None:
        super().__init__(message)
        if reason_code:
            self.reason_code = reason_code


class CalibrationConfigError(CalibrationError):
    reason_code = "invalid_config"


class CalibrationMethodError(CalibrationError):
    reason_code = "disallowed_method"


class CalibrationResponseError(CalibrationError):
    reason_code = "invalid_response"


def _number(
    value: Any,
    name: str,
    *,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CalibrationConfigError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise CalibrationConfigError(f"{name} must be finite")
    if minimum is not None and number < minimum:
        raise CalibrationConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise CalibrationConfigError(f"{name} must be <= {maximum}")
    return number


def validate_calibration_method(value: Any) -> str:
    if not isinstance(value, str):
        raise CalibrationMethodError("calibration method must be a string")
    method = value.strip().upper()
    if method not in ALLOWED_CALIBRATION_METHODS:
        raise CalibrationMethodError(
            "calibration only permits GET and HEAD requests"
        )
    return method


def _validate_url(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CalibrationConfigError("calibration URL must be a non-empty string")
    url = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise CalibrationConfigError("calibration URL must not contain control characters")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise CalibrationConfigError("calibration URL must use http or https")
    if not parsed.hostname:
        raise CalibrationConfigError("calibration URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise CalibrationConfigError("calibration URL must not include credentials")
    try:
        parsed.port
    except ValueError as exc:
        raise CalibrationConfigError("calibration URL has an invalid port") from exc
    return url


def _normalize_target(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        raise CalibrationConfigError("calibration target must not be empty")
    if "://" not in text:
        text = f"http://{text}"
    return _validate_url(text)


def _safe_url(url: str) -> str:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), netloc, path, "", ""))[:240]


def _safe_error(exc: Exception) -> str:
    message = re.sub(r"://[^/@\s]+@", "://[REDACTED]@", str(exc))
    message = re.sub(r"([?&][^=\s&]+)=([^&\s]+)", r"\1=[REDACTED]", message)
    message = " ".join(message.split())
    if len(message) > 160:
        message = message[:157] + "..."
    return f"{type(exc).__name__}: {message}" if message else type(exc).__name__


@dataclass(frozen=True)
class CalibrationPolicy:
    max_duration_seconds: float = DEFAULT_MAX_DURATION_SECONDS
    rate_limit: float = DEFAULT_CALIBRATION_RATE_LIMIT
    request_timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        duration = _number(
            self.max_duration_seconds,
            "max_duration_seconds",
            minimum=0.0,
        )
        if duration <= 0.0:
            raise CalibrationConfigError("max_duration_seconds must be > 0")
        rate = _number(
            self.rate_limit,
            "rate_limit",
            minimum=0.0,
            maximum=FALLBACK_RATE_LIMIT,
        )
        if rate <= 0.0:
            raise CalibrationConfigError("rate_limit must be > 0")
        timeout = _number(
            self.request_timeout_seconds,
            "request_timeout_seconds",
            minimum=0.0,
        )
        if timeout <= 0.0:
            raise CalibrationConfigError("request_timeout_seconds must be > 0")
        object.__setattr__(self, "max_duration_seconds", duration)
        object.__setattr__(self, "rate_limit", rate)
        object.__setattr__(self, "request_timeout_seconds", timeout)

    @property
    def interval_seconds(self) -> float:
        return 1.0 / self.rate_limit

    @classmethod
    def from_mapping(cls, value: Any) -> "CalibrationPolicy":
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise CalibrationConfigError("calibration policy must be an object")
        unknown = sorted(str(key) for key in set(value) - _POLICY_KEYS)
        if unknown:
            raise CalibrationConfigError(
                f"calibration policy has unknown keys: {unknown}"
            )
        return cls(
            max_duration_seconds=value.get(
                "max_duration_seconds", DEFAULT_MAX_DURATION_SECONDS
            ),
            rate_limit=value.get(
                "rate_limit", DEFAULT_CALIBRATION_RATE_LIMIT
            ),
            request_timeout_seconds=value.get(
                "request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT_SECONDS
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_duration_seconds": self.max_duration_seconds,
            "rate_limit": self.rate_limit,
            "request_timeout_seconds": self.request_timeout_seconds,
        }


@dataclass(frozen=True)
class CalibrationProbe:
    url: str
    method: str = "GET"

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", validate_calibration_method(self.method))
        object.__setattr__(self, "url", _validate_url(self.url))

    @property
    def safe_url(self) -> str:
        return _safe_url(self.url)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "url": self.safe_url,
        }


def _normalize_probe(item: Any, base_url: str) -> CalibrationProbe:
    if isinstance(item, CalibrationProbe):
        return item
    if isinstance(item, str):
        text = item.strip()
        url = urljoin(base_url, text) if text.startswith("/") else text
        return CalibrationProbe(url=url)
    if isinstance(item, Mapping):
        unknown = sorted(str(key) for key in set(item) - _PROBE_KEYS)
        if unknown:
            raise CalibrationConfigError(
                f"calibration probe has unknown keys: {unknown}"
            )
        raw_url = item.get("url", item.get("target"))
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise CalibrationConfigError("calibration probe requires a url")
        url = (
            urljoin(base_url, raw_url.strip())
            if raw_url.strip().startswith("/")
            else raw_url
        )
        return CalibrationProbe(
            url=str(url),
            method=item.get("method", "GET"),
        )
    if isinstance(item, (list, tuple)) and len(item) == 2:
        first, second = str(item[0]).strip(), str(item[1]).strip()
        if first.lower().startswith(("http://", "https://", "/")):
            url, method = first, second
        else:
            method, url = first, second
        resolved = urljoin(base_url, url) if url.startswith("/") else url
        return CalibrationProbe(url=resolved, method=method)
    raise CalibrationConfigError(
        "calibration probes must be URLs, objects, or (method, url) pairs"
    )


@dataclass(frozen=True)
class CalibrationSample:
    method: str
    url: str
    status_code: Optional[int] = None
    latency_ms: float = 0.0
    ok: bool = True
    error: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", validate_calibration_method(self.method))
        if not isinstance(self.url, str) or not self.url:
            raise CalibrationConfigError("sample url must be a non-empty string")
        object.__setattr__(self, "url", _safe_url(self.url))
        if self.status_code is not None:
            if isinstance(self.status_code, bool) or not isinstance(
                self.status_code, int
            ):
                raise CalibrationResponseError("status_code must be an integer")
            if not 100 <= self.status_code <= 599:
                raise CalibrationResponseError("status_code must be within 100..599")
        latency = _number(self.latency_ms, "latency_ms", minimum=0.0)
        object.__setattr__(self, "latency_ms", round(latency, 3))
        if not isinstance(self.ok, bool):
            raise CalibrationResponseError("sample ok must be a boolean")
        if not isinstance(self.error, str):
            raise CalibrationResponseError("sample error must be a string")
        if not self.ok and not self.error:
            object.__setattr__(self, "error", "transport_error")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "status_code": self.status_code,
            "latency_ms": self.latency_ms,
            "ok": self.ok,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "CalibrationSample":
        if not isinstance(raw, Mapping):
            raise CalibrationConfigError("calibration sample must be an object")
        return cls(
            method=raw.get("method", ""),
            url=str(raw.get("url", "")),
            status_code=raw.get("status_code"),
            latency_ms=raw.get("latency_ms", 0.0),
            ok=raw.get("ok", True),
            error=str(raw.get("error", "") or ""),
        )


@dataclass(frozen=True)
class CalibrationResult:
    state: str
    fallback: bool
    reason: str = ""
    samples: Tuple[CalibrationSample, ...] = ()
    elapsed_seconds: float = 0.0
    max_duration_seconds: float = DEFAULT_MAX_DURATION_SECONDS
    rate_limit: Optional[float] = None
    concurrency: Optional[int] = None
    cancelled: bool = False
    timed_out: bool = False
    policy_version: str = CALIBRATION_POLICY_VERSION
    schema_version: int = CALIBRATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        state = str(self.state or "").strip().lower()
        if state not in ("completed", "failed", "cancelled"):
            raise CalibrationConfigError(f"unsupported calibration state: {state!r}")
        object.__setattr__(self, "state", state)
        if not isinstance(self.fallback, bool):
            raise CalibrationConfigError("calibration fallback must be a boolean")
        if not isinstance(self.cancelled, bool) or not isinstance(self.timed_out, bool):
            raise CalibrationConfigError("calibration flags must be booleans")
        if state == "completed":
            if (
                self.fallback
                or self.rate_limit is not None
                or self.concurrency is not None
                or self.cancelled
                or self.timed_out
            ):
                raise CalibrationConfigError(
                    "completed calibration cannot carry fallback flags"
                )
        else:
            if not self.fallback:
                raise CalibrationConfigError("incomplete calibration must use fallback")
            if (
                isinstance(self.rate_limit, bool)
                or not isinstance(self.rate_limit, (int, float))
                or float(self.rate_limit) != FALLBACK_RATE_LIMIT
            ):
                raise CalibrationConfigError("fallback rate_limit must equal 1.0")
            if (
                isinstance(self.concurrency, bool)
                or not isinstance(self.concurrency, int)
                or self.concurrency != FALLBACK_CONCURRENCY
            ):
                raise CalibrationConfigError("fallback concurrency must equal 1")
        if (state == "cancelled") != self.cancelled:
            raise CalibrationConfigError(
                "cancelled state and cancelled flag must agree"
            )
        elapsed = _number(self.elapsed_seconds, "elapsed_seconds", minimum=0.0)
        duration = _number(
            self.max_duration_seconds,
            "max_duration_seconds",
            minimum=0.0,
        )
        if duration <= 0.0:
            raise CalibrationConfigError("max_duration_seconds must be > 0")
        if not isinstance(self.samples, (list, tuple)):
            raise CalibrationConfigError("calibration samples must be a sequence")
        samples = tuple(
            item if isinstance(item, CalibrationSample) else CalibrationSample.from_dict(item)
            for item in self.samples
        )
        if not isinstance(self.reason, str):
            raise CalibrationConfigError("calibration reason must be a string")
        if not isinstance(self.policy_version, str) or not self.policy_version:
            raise CalibrationConfigError("calibration policy_version must be set")
        if self.schema_version != CALIBRATION_SCHEMA_VERSION:
            raise CalibrationConfigError("unsupported calibration schema version")
        object.__setattr__(self, "elapsed_seconds", round(elapsed, 3))
        object.__setattr__(self, "max_duration_seconds", duration)
        object.__setattr__(self, "samples", samples)

    @property
    def completed(self) -> bool:
        return self.state == "completed" and not self.fallback

    @property
    def fallback_limits(self) -> Dict[str, Any]:
        return {
            "rate_limit": FALLBACK_RATE_LIMIT,
            "concurrency": FALLBACK_CONCURRENCY,
        }

    @classmethod
    def fallback_result(
        cls,
        *,
        policy: Optional[CalibrationPolicy] = None,
        reason: str = "calibration_failed",
        state: str = "failed",
        samples: Iterable[CalibrationSample] = (),
        elapsed_seconds: float = 0.0,
        cancelled: bool = False,
        timed_out: bool = False,
        policy_version: str = CALIBRATION_POLICY_VERSION,
    ) -> "CalibrationResult":
        selected = policy if isinstance(policy, CalibrationPolicy) else CalibrationPolicy()
        normalized_state = "cancelled" if (state == "cancelled" or cancelled) else "failed"
        return cls(
            state=normalized_state,
            fallback=True,
            reason=str(reason or "calibration_failed"),
            samples=tuple(samples),
            elapsed_seconds=elapsed_seconds,
            max_duration_seconds=selected.max_duration_seconds,
            rate_limit=FALLBACK_RATE_LIMIT,
            concurrency=FALLBACK_CONCURRENCY,
            cancelled=bool(cancelled or normalized_state == "cancelled"),
            timed_out=bool(timed_out),
            policy_version=policy_version,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "state": self.state,
            "completed": self.completed,
            "fallback": self.fallback,
            "reason": self.reason,
            "cancelled": self.cancelled,
            "timed_out": self.timed_out,
            "rate_limit": self.rate_limit,
            "concurrency": self.concurrency,
            "fallback_limits": self.fallback_limits,
            "elapsed_seconds": self.elapsed_seconds,
            "max_duration_seconds": self.max_duration_seconds,
            "policy_version": self.policy_version,
            "sample_count": len(self.samples),
            "samples": [sample.to_dict() for sample in self.samples],
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "CalibrationResult":
        if not isinstance(raw, Mapping):
            raise CalibrationConfigError("calibration result must be an object")
        missing = sorted(str(key) for key in _RESULT_KEYS - set(raw))
        if missing:
            raise CalibrationConfigError(
                f"calibration result is missing fields: {missing}"
            )
        schema_version = raw.get("schema_version")
        if isinstance(schema_version, bool) or schema_version != CALIBRATION_SCHEMA_VERSION:
            raise CalibrationConfigError("unsupported calibration schema version")
        samples_raw = raw.get("samples")
        if not isinstance(samples_raw, (list, tuple)):
            raise CalibrationConfigError("calibration samples must be a sequence")
        state = str(raw.get("state", "")).strip().lower()
        fallback = raw.get("fallback")
        if not isinstance(fallback, bool):
            raise CalibrationConfigError("calibration fallback must be a boolean")
        completed_flag = raw.get("completed")
        if not isinstance(completed_flag, bool) or completed_flag != (
            state == "completed" and not fallback
        ):
            raise CalibrationConfigError("calibration completed flag is inconsistent")
        elapsed_seconds = _number(
            raw.get("elapsed_seconds"), "elapsed_seconds", minimum=0.0
        )
        max_duration_seconds = _number(
            raw.get("max_duration_seconds"), "max_duration_seconds", minimum=0.0
        )
        cancelled = raw.get("cancelled")
        timed_out = raw.get("timed_out")
        if not isinstance(cancelled, bool) or not isinstance(timed_out, bool):
            raise CalibrationConfigError("calibration flags must be booleans")
        result = cls(
            state=state,
            fallback=fallback,
            reason=str(raw.get("reason", "") or ""),
            samples=tuple(CalibrationSample.from_dict(item) for item in samples_raw),
            elapsed_seconds=elapsed_seconds,
            max_duration_seconds=max_duration_seconds,
            rate_limit=raw.get("rate_limit"),
            concurrency=raw.get("concurrency"),
            cancelled=cancelled,
            timed_out=timed_out,
            policy_version=str(raw.get("policy_version", "") or ""),
            schema_version=schema_version,
        )
        if result.completed:
            if result.elapsed_seconds > result.max_duration_seconds + 0.001:
                raise CalibrationConfigError(
                    "completed calibration exceeded its duration cap"
                )
        return result


def calibration_result_from_value(value: Any) -> CalibrationResult:
    if isinstance(value, CalibrationResult):
        return value
    if isinstance(value, Mapping):
        return CalibrationResult.from_dict(value)
    raise CalibrationConfigError("calibration result must be an object or result")


def _clock_seconds(clock: Callable[[], Any]) -> float:
    value = clock()
    if isinstance(value, datetime):
        observed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return observed.timestamp()
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CalibrationConfigError("calibration clock must return seconds or datetime")
    number = float(value)
    if not math.isfinite(number):
        raise CalibrationConfigError("calibration clock returned a non-finite value")
    return number


def _response_values(
    raw: Any,
) -> Tuple[Optional[int], Optional[float], Optional[str], Optional[bool]]:
    code: Any = None
    latency: Any = None
    error: Any = None
    ok: Any = None
    if raw is None:
        return None, None, None, None
    if isinstance(raw, bool):
        raise CalibrationResponseError("boolean is not a calibration response")
    if isinstance(raw, int):
        code = raw
    elif isinstance(raw, Mapping):
        code = raw.get("status_code", raw.get("status", raw.get("code")))
        latency = raw.get("latency_ms")
        error = raw.get("error")
        ok = raw.get("ok")
    elif isinstance(raw, (list, tuple)) and len(raw) >= 3:
        code = raw[2]
    else:
        recognized = False
        for name in ("status_code", "status", "code"):
            if hasattr(raw, name):
                code = getattr(raw, name)
                recognized = True
                break
        latency = getattr(raw, "latency_ms", None)
        error = getattr(raw, "error", None)
        ok = getattr(raw, "ok", None)
        if not recognized and latency is None and error is None and ok is None:
            raise CalibrationResponseError("unsupported calibration response")
    if isinstance(code, bool):
        raise CalibrationResponseError("response status_code must be an integer")
    if isinstance(code, str) and code.strip().isdigit():
        code = int(code.strip())
    if code is not None:
        if not isinstance(code, int) or not 100 <= code <= 599:
            raise CalibrationResponseError("response status_code is invalid")
    if latency is not None:
        latency = _number(latency, "response.latency_ms", minimum=0.0)
    if error is not None and not isinstance(error, str):
        error = str(error)
    if ok is not None and not isinstance(ok, bool):
        raise CalibrationResponseError("response ok must be a boolean")
    return code, latency, error, ok


def _coerce_sample(
    probe: CalibrationProbe,
    raw: Any,
    measured_latency_ms: float,
) -> CalibrationSample:
    code, latency, error, ok = _response_values(raw)
    failed = ok is False or bool(error)
    if failed and not error:
        error = "response_error"
    return CalibrationSample(
        method=probe.method,
        url=probe.safe_url,
        status_code=code,
        latency_ms=latency if latency is not None else measured_latency_ms,
        ok=not failed,
        error=str(error or ""),
    )


class BaselineCalibrator:
    """Run a bounded GET/HEAD calibration at a maximum of one request/second."""

    def __init__(
        self,
        target: Any,
        *,
        policy: Optional[Any] = None,
        transport: Optional[Callable[..., Any]] = None,
        probes: Optional[Any] = None,
        clock: Optional[Callable[[], Any]] = None,
        sleeper: Optional[Callable[[float], Any]] = None,
        cancel_event: Optional[Any] = None,
        policy_version: str = CALIBRATION_POLICY_VERSION,
    ):
        self.target = _normalize_target(target)
        self.policy = (
            policy
            if isinstance(policy, CalibrationPolicy)
            else CalibrationPolicy.from_mapping(policy)
        )
        self.transport = transport
        self._raw_probes = probes
        if clock is not None and not callable(clock):
            raise CalibrationConfigError("calibration clock must be callable")
        self.clock = clock or time.monotonic
        if sleeper is not None and not callable(sleeper):
            raise CalibrationConfigError("calibration sleeper must be callable")
        self.sleeper = sleeper
        if cancel_event is not None and not callable(
            getattr(cancel_event, "is_set", None)
        ):
            raise CalibrationConfigError("cancel_event must expose is_set()")
        self.cancel_event = cancel_event
        self.policy_version = str(
            policy_version or CALIBRATION_POLICY_VERSION
        )

    def _resolve_probes(self) -> Tuple[CalibrationProbe, ...]:
        raw = self._raw_probes
        if raw is None:
            items: Sequence[Any] = (
                CalibrationProbe(self.target, "GET"),
                CalibrationProbe(self.target, "HEAD"),
            )
        elif isinstance(raw, (str, Mapping, CalibrationProbe)):
            items = (raw,)
        else:
            items = tuple(raw)
        return tuple(_normalize_probe(item, self.target) for item in items)

    def _cancelled(self) -> bool:
        if self.cancel_event is None:
            return False
        try:
            return bool(self.cancel_event.is_set())
        except Exception:
            return True

    def _elapsed(self, started: float) -> float:
        return max(0.0, _clock_seconds(self.clock) - started)

    def _wait(self, seconds: float) -> None:
        if seconds <= 0.0:
            return
        if self.sleeper is not None:
            self.sleeper(seconds)
            return
        waiter = getattr(self.cancel_event, "wait", None) if self.cancel_event else None
        if callable(waiter):
            waiter(seconds)
            return
        time.sleep(seconds)

    def _fallback(
        self,
        reason: str,
        *,
        state: str = "failed",
        started: Optional[float] = None,
        samples: Iterable[CalibrationSample] = (),
        cancelled: bool = False,
        timed_out: bool = False,
    ) -> CalibrationResult:
        elapsed = 0.0
        if started is not None:
            try:
                elapsed = self._elapsed(started)
            except Exception:
                elapsed = 0.0
        return CalibrationResult.fallback_result(
            policy=self.policy,
            reason=reason,
            state=state,
            samples=samples,
            elapsed_seconds=elapsed,
            cancelled=cancelled,
            timed_out=timed_out,
            policy_version=self.policy_version,
        )

    def run(self) -> CalibrationResult:
        samples: List[CalibrationSample] = []
        try:
            started = _clock_seconds(self.clock)
        except Exception as exc:
            return self._fallback(
                f"clock_error: {_safe_error(exc)}",
                state="failed",
            )
        deadline = started + self.policy.max_duration_seconds
        if self._cancelled():
            return self._fallback(
                "cancelled",
                state="cancelled",
                started=started,
                samples=samples,
                cancelled=True,
            )
        try:
            probes = self._resolve_probes()
        except CalibrationError as exc:
            return self._fallback(
                str(exc),
                state="failed",
                started=started,
                samples=samples,
            )
        except Exception:
            return self._fallback(
                "invalid calibration probe",
                state="failed",
                started=started,
                samples=samples,
            )
        if not probes:
            return self._fallback(
                "no calibration probes configured",
                state="failed",
                started=started,
                samples=samples,
            )
        if not callable(self.transport):
            return self._fallback(
                "calibration transport is unavailable",
                state="failed",
                started=started,
                samples=samples,
            )

        interval = self.policy.interval_seconds
        last_start: Optional[float] = None
        for probe in probes:
            if self._cancelled():
                return self._fallback(
                    "cancelled",
                    state="cancelled",
                    started=started,
                    samples=samples,
                    cancelled=True,
                )
            try:
                now = _clock_seconds(self.clock)
            except Exception as exc:
                return self._fallback(
                    f"clock_error: {_safe_error(exc)}",
                    state="failed",
                    started=started,
                    samples=samples,
                )
            if now >= deadline:
                return self._fallback(
                    "calibration duration cap reached",
                    state="failed",
                    started=started,
                    samples=samples,
                    timed_out=True,
                )
            if last_start is not None:
                while True:
                    if self._cancelled():
                        return self._fallback(
                            "cancelled",
                            state="cancelled",
                            started=started,
                            samples=samples,
                            cancelled=True,
                        )
                    try:
                        now = _clock_seconds(self.clock)
                    except Exception as exc:
                        return self._fallback(
                            f"clock_error: {_safe_error(exc)}",
                            state="failed",
                            started=started,
                            samples=samples,
                        )
                    if now >= deadline:
                        return self._fallback(
                            "calibration duration cap reached",
                            state="failed",
                            started=started,
                            samples=samples,
                            timed_out=True,
                        )
                    delay = interval - max(0.0, now - last_start)
                    if delay <= 0.0:
                        break
                    wait_seconds = min(delay, deadline - now)
                    if wait_seconds <= 0.0:
                        return self._fallback(
                            "calibration duration cap reached",
                            state="failed",
                            started=started,
                            samples=samples,
                            timed_out=True,
                        )
                    try:
                        self._wait(wait_seconds)
                    except Exception as exc:
                        return self._fallback(
                            f"calibration wait failed: {_safe_error(exc)}",
                            state="failed",
                            started=started,
                            samples=samples,
                        )
                    if self._cancelled():
                        return self._fallback(
                            "cancelled",
                            state="cancelled",
                            started=started,
                            samples=samples,
                            cancelled=True,
                        )
                    try:
                        after_wait = _clock_seconds(self.clock)
                    except Exception as exc:
                        return self._fallback(
                            f"clock_error: {_safe_error(exc)}",
                            state="failed",
                            started=started,
                            samples=samples,
                        )
                    if after_wait <= now:
                        return self._fallback(
                            "calibration clock did not advance during wait",
                            state="failed",
                            started=started,
                            samples=samples,
                        )
                    if after_wait >= deadline:
                        return self._fallback(
                            "calibration duration cap reached",
                            state="failed",
                            started=started,
                            samples=samples,
                            timed_out=True,
                        )
            try:
                request_started = _clock_seconds(self.clock)
            except Exception as exc:
                return self._fallback(
                    f"clock_error: {_safe_error(exc)}",
                    state="failed",
                    started=started,
                    samples=samples,
                )
            remaining = deadline - request_started
            if remaining <= 0.0:
                return self._fallback(
                    "calibration duration cap reached",
                    state="failed",
                    started=started,
                    samples=samples,
                    timed_out=True,
                )
            timeout = min(self.policy.request_timeout_seconds, remaining)
            try:
                raw = self.transport(probe, timeout=timeout)
            except Exception as exc:
                after = request_started
                try:
                    after = _clock_seconds(self.clock)
                except Exception:
                    pass
                failed_sample = CalibrationSample(
                    method=probe.method,
                    url=probe.safe_url,
                    status_code=None,
                    latency_ms=max(0.0, (after - request_started) * 1000.0),
                    ok=False,
                    error=_safe_error(exc),
                )
                samples.append(failed_sample)
                if self._cancelled():
                    return self._fallback(
                        "cancelled",
                        state="cancelled",
                        started=started,
                        samples=samples,
                        cancelled=True,
                    )
                if isinstance(exc, TimeoutError):
                    return self._fallback(
                        "calibration request timed out",
                        state="failed",
                        started=started,
                        samples=samples,
                        timed_out=True,
                    )
                if after >= deadline:
                    return self._fallback(
                        "calibration duration cap reached",
                        state="failed",
                        started=started,
                        samples=samples,
                        timed_out=True,
                    )
                return self._fallback(
                    f"calibration transport failed: {_safe_error(exc)}",
                    state="failed",
                    started=started,
                    samples=samples,
                )
            try:
                after = _clock_seconds(self.clock)
            except Exception as exc:
                return self._fallback(
                    f"clock_error: {_safe_error(exc)}",
                    state="failed",
                    started=started,
                    samples=samples,
                )
            measured = max(0.0, (after - request_started) * 1000.0)
            try:
                sample = _coerce_sample(probe, raw, measured)
            except CalibrationError as exc:
                failed_sample = CalibrationSample(
                    method=probe.method,
                    url=probe.safe_url,
                    latency_ms=measured,
                    ok=False,
                    error=str(exc),
                )
                samples.append(failed_sample)
                return self._fallback(
                    f"invalid calibration response: {exc}",
                    state="failed",
                    started=started,
                    samples=samples,
                )
            samples.append(sample)
            if self._cancelled():
                return self._fallback(
                    "cancelled",
                    state="cancelled",
                    started=started,
                    samples=samples,
                    cancelled=True,
                )
            if after >= deadline:
                return self._fallback(
                    "calibration duration cap reached",
                    state="failed",
                    started=started,
                    samples=samples,
                    timed_out=True,
                )
            if not sample.ok:
                return self._fallback(
                    f"calibration transport failed: {sample.error}",
                    state="failed",
                    started=started,
                    samples=samples,
                )
            last_start = request_started
        try:
            elapsed = self._elapsed(started)
        except Exception as exc:
            return self._fallback(
                f"clock_error: {_safe_error(exc)}",
                state="failed",
                started=None,
                samples=samples,
            )
        if elapsed >= self.policy.max_duration_seconds:
            return self._fallback(
                "calibration duration cap reached",
                state="failed",
                started=started,
                samples=samples,
                timed_out=True,
            )
        return CalibrationResult(
            state="completed",
            fallback=False,
            reason="",
            samples=tuple(samples),
            elapsed_seconds=elapsed,
            max_duration_seconds=self.policy.max_duration_seconds,
            rate_limit=None,
            concurrency=None,
            cancelled=False,
            timed_out=False,
            policy_version=self.policy_version,
        )
