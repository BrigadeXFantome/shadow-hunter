#!/usr/bin/env python3
"""Deterministic, read-only business impact and cost model inputs for pentx."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from graph_events import ensure_no_secrets, require_text, validate_json_value


COST_MODELS_SCHEMA_VERSION = "1.0"
DEFAULT_COST_MODELS_PATH = (
    Path(__file__).resolve().parents[2] / "config" / "cost_models.json"
)
MAX_COST_MODELS_BYTES = 262_144
MAX_MODELS = 256
MAX_TEXT_LENGTH = 512
MAX_NOTES_LENGTH = 4096
MAX_LIST_ITEMS = 64
MAX_LIST_ITEM_LENGTH = 512
MAX_AMOUNT = 1_000_000_000_000.0
MAX_SCOPE_LENGTH = 256
MAX_TRACE_PATH_ITEMS = 64
IMPACT_LABELS = (
    "Operator-Provided",
    "Model-Based-Estimate",
    "Not-Quantified",
)
IMPACT_BEARING_NODE_TYPES = frozenset({"BusinessAsset", "Data"})
DEFAULT_IMPACT_WEIGHT = 0.25
DEFAULT_PRIORITY = 50
IMPACT_WEIGHTING_VERSION = "1.0"
IMPACT_CRITERION_VERSION = "1.0"
IMPACT_TRACE_VERSION = "1.0"
_OPERATOR_SOURCE = "Operator"
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

class BusinessImpactError(ValueError):
    """Base error for invalid or unavailable business impact data."""

    reason_code = "business_impact_invalid"


class BusinessImpactLoadError(BusinessImpactError):
    """Raised when the local cost model catalog cannot be safely loaded."""

    reason_code = "cost_models_load_failed"


class BusinessImpactValidationError(BusinessImpactError):
    """Raised when impact or model data violates a closed contract."""

    reason_code = "business_impact_validation_failed"


class BusinessImpactSecretError(BusinessImpactValidationError):
    """Raised when impact or model data appears to contain a secret."""

    reason_code = "business_impact_secret_rejected"


def _text(value: Any, name: str, *, maximum: int = MAX_TEXT_LENGTH) -> str:
    if not isinstance(value, str):
        raise BusinessImpactValidationError(f"{name} must be a string")
    try:
        parsed = require_text(value, name, max_length=maximum)
        ensure_no_secrets(parsed)
    except Exception as exc:
        if "secret" in str(exc).lower():
            raise BusinessImpactSecretError(f"{name} is not allowed") from exc
        raise BusinessImpactValidationError(str(exc)) from exc
    return parsed


def _optional_text(
    value: Any,
    name: str,
    *,
    maximum: int = MAX_TEXT_LENGTH,
) -> str:
    if value is None or value == "":
        return ""
    return _text(value, name, maximum=maximum)


def _number(
    value: Any,
    name: str,
    *,
    minimum: float = 0.0,
    maximum: Optional[float] = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BusinessImpactValidationError(f"{name} must be numeric")
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < minimum:
        raise BusinessImpactValidationError(f"{name} is outside the allowed range")
    if maximum is not None and parsed > maximum:
        raise BusinessImpactValidationError(f"{name} is outside the allowed range")
    return parsed


def _optional_number(
    value: Any,
    name: str,
    *,
    minimum: float = 0.0,
    maximum: Optional[float] = None,
) -> Optional[float]:
    if value is None:
        return None
    return _number(value, name, minimum=minimum, maximum=maximum)


def _label(value: Any) -> str:
    if value not in IMPACT_LABELS:
        raise BusinessImpactValidationError("impact_label is not supported")
    return str(value)


def _currency(value: Any) -> str:
    text = _text(value, "currency", maximum=3)
    if _CURRENCY_RE.fullmatch(text) is None:
        raise BusinessImpactValidationError("currency must be a 3-letter uppercase code")
    return text


def _source_date(value: Any) -> str:
    text = _text(value, "source_date", maximum=32)
    if _DATE_RE.fullmatch(text) is None:
        raise BusinessImpactValidationError("source_date must use YYYY-MM-DD")
    try:
        date.fromisoformat(text)
    except ValueError as exc:
        raise BusinessImpactValidationError("source_date is not a valid date") from exc
    return text


def _text_items(value: Any, name: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise BusinessImpactValidationError(f"{name} must be a list")
    if len(value) > MAX_LIST_ITEMS:
        raise BusinessImpactValidationError(f"{name} has too many items")
    result: List[str] = []
    for index, item in enumerate(value):
        result.append(
            _text(
                item,
                f"{name}[{index}]",
                maximum=MAX_LIST_ITEM_LENGTH,
            )
        )
    return tuple(result)


def _sorted_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): _sorted_json(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_sorted_json(item) for item in value]
    return value


def _canonical(value: Any) -> str:
    return json.dumps(
        _sorted_json(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _ensure_safe_mapping(value: Mapping[str, Any], name: str) -> None:
    try:
        validate_json_value(dict(value))
        ensure_no_secrets(dict(value))
    except Exception as exc:
        if "secret" in str(exc).lower():
            raise BusinessImpactSecretError(f"{name} is not allowed") from exc
        raise BusinessImpactValidationError(f"{name} is invalid") from exc


def _reject_unknown_fields(
    value: Mapping[str, Any],
    allowed: Iterable[str],
    kind: str,
) -> None:
    allowed_set = set(allowed)
    unknown = sorted(str(key) for key in value if str(key) not in allowed_set)
    if unknown:
        raise BusinessImpactValidationError(f"unknown {kind} field: {unknown[0]}")


def _require_fields(
    value: Mapping[str, Any],
    required: Iterable[str],
    kind: str,
) -> None:
    for name in required:
        if name not in value:
            raise BusinessImpactValidationError(f"{kind} missing field: {name}")


@dataclass(frozen=True)
class CostModel:
    model_id: str
    version: str
    source: str
    source_date: str
    region: str
    currency: str
    unit: str
    low: float
    high: float
    confidence: float
    assumptions: Tuple[str, ...] = ()
    limitations: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        model_id = _text(self.model_id, "model_id", maximum=128)
        version = _text(self.version, "version", maximum=64)
        source = _text(self.source, "source", maximum=512)
        source_date = _source_date(self.source_date)
        region = _text(self.region, "region", maximum=128)
        currency = _currency(self.currency)
        unit = _text(self.unit, "unit", maximum=128)
        is_score = unit.strip().lower() == "score"
        maximum = 1.0 if is_score else MAX_AMOUNT
        low = _number(self.low, "low", maximum=maximum)
        high = _number(self.high, "high", maximum=maximum)
        if high < low:
            raise BusinessImpactValidationError("high must be greater than or equal to low")
        confidence = _number(self.confidence, "confidence", maximum=1.0)
        assumptions = _text_items(self.assumptions, "assumptions")
        limitations = _text_items(self.limitations, "limitations")
        _ensure_safe_mapping(self.to_dict(), "cost model")
        object.__setattr__(self, "model_id", model_id)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "source_date", source_date)
        object.__setattr__(self, "region", region)
        object.__setattr__(self, "currency", currency)
        object.__setattr__(self, "unit", unit)
        object.__setattr__(self, "low", low)
        object.__setattr__(self, "high", high)
        object.__setattr__(self, "confidence", confidence)
        object.__setattr__(self, "assumptions", assumptions)
        object.__setattr__(self, "limitations", limitations)

    @classmethod
    def from_value(cls, value: Any) -> "CostModel":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise BusinessImpactValidationError("cost model must be an object")
        _ensure_safe_mapping(value, "cost model")
        allowed = set(cls.__dataclass_fields__)
        _reject_unknown_fields(value, allowed, "cost model")
        required = (
            "model_id",
            "version",
            "source",
            "source_date",
            "region",
            "currency",
            "unit",
            "low",
            "high",
            "confidence",
        )
        _require_fields(value, required, "cost model")
        try:
            return cls(**{key: value[key] for key in allowed if key in value})
        except BusinessImpactError:
            raise
        except Exception as exc:
            raise BusinessImpactValidationError("cost model is invalid") from exc

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model_id": self.model_id,
            "version": self.version,
            "source": self.source,
            "source_date": self.source_date,
            "region": self.region,
            "currency": self.currency,
            "unit": self.unit,
            "low": float(self.low),
            "high": float(self.high),
            "confidence": float(self.confidence),
        }
        if self.assumptions:
            payload["assumptions"] = list(self.assumptions)
        if self.limitations:
            payload["limitations"] = list(self.limitations)
        return payload

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(_canonical(self.to_dict()).encode("utf-8")).hexdigest()

    def to_impact(self, asset_id: str, scope: str = "") -> "BusinessImpact":
        return BusinessImpact(
            asset_id=asset_id,
            impact_label="Model-Based-Estimate",
            scope=scope,
            model_id=self.model_id,
            version=self.version,
            source=self.source,
            source_date=self.source_date,
            region=self.region,
            currency=self.currency,
            unit=self.unit,
            low=self.low,
            high=self.high,
            confidence=self.confidence,
            assumptions=self.assumptions,
            limitations=self.limitations,
        )


@dataclass(frozen=True)
class CostModelCatalog:
    schema_version: str = COST_MODELS_SCHEMA_VERSION
    models: Tuple[CostModel, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.schema_version != COST_MODELS_SCHEMA_VERSION:
            raise BusinessImpactValidationError(
                "unsupported cost models schema_version"
            )
        raw_models = tuple(self.models)
        if not raw_models:
            raise BusinessImpactValidationError("cost models must not be empty")
        if len(raw_models) > MAX_MODELS:
            raise BusinessImpactValidationError("too many cost models")
        models = tuple(
            model if isinstance(model, CostModel) else CostModel.from_value(model)
            for model in raw_models
        )
        seen = set()
        for model in models:
            if model.model_id in seen:
                raise BusinessImpactValidationError(
                    f"duplicate cost model id: {model.model_id}"
                )
            seen.add(model.model_id)
        _ensure_safe_mapping(self.to_dict(), "cost model catalog")
        object.__setattr__(self, "schema_version", COST_MODELS_SCHEMA_VERSION)
        object.__setattr__(self, "models", models)

    @classmethod
    def from_value(cls, value: Any) -> "CostModelCatalog":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise BusinessImpactValidationError("cost model catalog must be an object")
        _ensure_safe_mapping(value, "cost model catalog")
        _reject_unknown_fields(value, ("schema_version", "models"), "cost model catalog")
        _require_fields(value, ("schema_version", "models"), "cost model catalog")
        raw_models = value.get("models")
        if not isinstance(raw_models, (list, tuple)):
            raise BusinessImpactValidationError("models must be a list")
        try:
            return cls(
                schema_version=value["schema_version"],
                models=tuple(CostModel.from_value(item) for item in raw_models),
            )
        except BusinessImpactError:
            raise
        except Exception as exc:
            raise BusinessImpactValidationError("cost model catalog is invalid") from exc

    @classmethod
    def from_path(cls, path: Optional[Any] = None) -> "CostModelCatalog":
        model_path = DEFAULT_COST_MODELS_PATH if path is None else Path(path)
        try:
            raw = model_path.read_bytes()
        except OSError as exc:
            raise BusinessImpactLoadError("cannot read local cost models") from exc
        if len(raw) > MAX_COST_MODELS_BYTES:
            raise BusinessImpactLoadError("local cost models file is too large")
        try:
            decoded = raw.decode("utf-8")
            payload = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BusinessImpactLoadError("local cost models are not valid UTF-8 JSON") from exc
        try:
            return cls.from_value(payload)
        except BusinessImpactError as exc:
            raise BusinessImpactLoadError(str(exc)) from exc

    def get(self, model_id: Any) -> Optional[CostModel]:
        if not isinstance(model_id, str) or not model_id.strip():
            return None
        key = model_id.strip()
        for model in self.models:
            if model.model_id == key:
                return model
        return None

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(_canonical(self.to_dict()).encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "models": [model.to_dict() for model in self.models],
        }


@lru_cache(maxsize=1)
def _cached_default_catalog() -> CostModelCatalog:
    return CostModelCatalog.from_path()


def load_cost_models(path: Optional[Any] = None) -> CostModelCatalog:
    if path is None:
        return _cached_default_catalog()
    return CostModelCatalog.from_path(path)


def clear_cost_model_cache() -> None:
    _cached_default_catalog.cache_clear()


@dataclass(frozen=True)
class BusinessImpact:
    asset_id: str
    impact_label: str = "Not-Quantified"
    scope: str = ""
    currency: str = ""
    unit: str = ""
    low: Optional[float] = None
    high: Optional[float] = None
    confidence: Optional[float] = None
    source: str = ""
    source_date: str = ""
    region: str = ""
    model_id: str = ""
    version: str = ""
    assumptions: Tuple[str, ...] = ()
    limitations: Tuple[str, ...] = ()
    notes: str = ""

    def __post_init__(self) -> None:
        asset_id = _text(self.asset_id, "asset_id", maximum=256)
        label = _label(self.impact_label)
        scope = _optional_text(self.scope, "scope", maximum=MAX_SCOPE_LENGTH)
        currency = _optional_text(self.currency, "currency", maximum=3)
        if currency:
            currency = _currency(currency)
        unit = _optional_text(self.unit, "unit", maximum=128)
        low = _optional_number(self.low, "low", maximum=MAX_AMOUNT)
        high = _optional_number(self.high, "high", maximum=MAX_AMOUNT)
        if high is not None and low is None:
            raise BusinessImpactValidationError("high requires low")
        if low is not None and high is not None and high < low:
            raise BusinessImpactValidationError(
                "high must be greater than or equal to low"
            )
        if unit.strip().lower() == "score":
            for name, amount in (("low", low), ("high", high)):
                if amount is not None and amount > 1.0:
                    raise BusinessImpactValidationError(
                        f"{name} must be between 0 and 1 for score units"
                    )
        confidence = _optional_number(
            self.confidence, "confidence", maximum=1.0
        )
        source = _optional_text(self.source, "source", maximum=512)
        source_date = (
            _source_date(self.source_date) if self.source_date else ""
        )
        region = _optional_text(self.region, "region", maximum=128)
        model_id = _optional_text(self.model_id, "model_id", maximum=128)
        version = _optional_text(self.version, "version", maximum=64)
        assumptions = _text_items(self.assumptions, "assumptions")
        limitations = _text_items(self.limitations, "limitations")
        notes = _optional_text(self.notes, "notes", maximum=MAX_NOTES_LENGTH)

        if label == "Not-Quantified":
            if any(
                value is not None
                for value in (low, high, confidence)
            ) or any(
                value
                for value in (
                    currency,
                    unit,
                    source,
                    source_date,
                    region,
                    model_id,
                    version,
                    assumptions,
                    limitations,
                )
            ):
                raise BusinessImpactValidationError(
                    "Not-Quantified impact must not include estimate values"
                )
        elif label == "Operator-Provided":
            if low is None:
                raise BusinessImpactValidationError(
                    "Operator-Provided impact requires low"
                )
            if not source:
                source = _OPERATOR_SOURCE
        else:
            required = (
                ("model_id", model_id),
                ("version", version),
                ("source", source),
                ("source_date", source_date),
                ("region", region),
                ("currency", currency),
                ("unit", unit),
            )
            for name, value in required:
                if not value:
                    raise BusinessImpactValidationError(
                        f"Model-Based-Estimate missing {name}"
                    )
            if low is None:
                raise BusinessImpactValidationError(
                    "Model-Based-Estimate requires low"
                )
            if confidence is None:
                raise BusinessImpactValidationError(
                    "Model-Based-Estimate requires confidence"
                )

        object.__setattr__(self, "asset_id", asset_id)
        object.__setattr__(self, "impact_label", label)
        object.__setattr__(self, "scope", scope)
        object.__setattr__(self, "currency", currency)
        object.__setattr__(self, "unit", unit)
        object.__setattr__(self, "low", low)
        object.__setattr__(self, "high", high)
        object.__setattr__(self, "confidence", confidence)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "source_date", source_date)
        object.__setattr__(self, "region", region)
        object.__setattr__(self, "model_id", model_id)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "assumptions", assumptions)
        object.__setattr__(self, "limitations", limitations)
        object.__setattr__(self, "notes", notes)
        _ensure_safe_mapping(self.to_dict(), "business impact")

    @property
    def label(self) -> str:
        return self.impact_label

    @classmethod
    def not_quantified(
        cls,
        asset_id: str,
        scope: str = "",
        *,
        notes: str = "",
    ) -> "BusinessImpact":
        return cls(
            asset_id=asset_id,
            impact_label="Not-Quantified",
            scope=scope,
            notes=notes,
        )

    @classmethod
    def from_value(cls, value: Any) -> "BusinessImpact":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise BusinessImpactValidationError("business impact must be an object")
        _ensure_safe_mapping(value, "business impact")
        allowed = set(cls.__dataclass_fields__) | {"label"}
        _reject_unknown_fields(value, allowed, "business impact")
        _require_fields(value, ("asset_id",), "business impact")
        if "impact_label" not in value and "label" not in value:
            raise BusinessImpactValidationError(
                "business impact missing field: impact_label"
            )
        cleaned = {
            key: value[key]
            for key in cls.__dataclass_fields__
            if key in value
        }
        if "label" in value and "impact_label" not in cleaned:
            cleaned["impact_label"] = value["label"]
        try:
            return cls(**cleaned)
        except BusinessImpactError:
            raise
        except Exception as exc:
            raise BusinessImpactValidationError("business impact is invalid") from exc

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "asset_id": self.asset_id,
            "impact_label": self.impact_label,
        }
        for name in (
            "currency",
            "unit",
            "source",
            "source_date",
            "region",
            "model_id",
            "version",
            "notes",
        ):
            value = getattr(self, name)
            if value:
                payload[name] = value
        for name in ("low", "high", "confidence"):
            value = getattr(self, name)
            if value is not None:
                payload[name] = float(value)
        if self.assumptions:
            payload["assumptions"] = list(self.assumptions)
        if self.limitations:
            payload["limitations"] = list(self.limitations)
        return payload

    def deterministic_score(self) -> Optional[float]:
        if self.impact_label == "Not-Quantified":
            return None
        if self.unit.strip().lower() != "score":
            return None
        if self.low is None or self.low < 0.0 or self.low > 1.0:
            return None
        if self.high is not None and (
            not math.isfinite(float(self.high))
            or float(self.high) < self.low
            or float(self.high) > 1.0
        ):
            return None
        return round(float(self.low), 6)

    def score_range(self) -> Optional[Tuple[float, float]]:
        low = self.deterministic_score()
        if low is None:
            return None
        high = low if self.high is None else round(float(self.high), 6)
        return low, high


def _impact_from_operator_payload(
    asset_id: str,
    payload: Any,
    *,
    scope: str = "",
) -> BusinessImpact:
    if isinstance(payload, BusinessImpact):
        if payload.impact_label == "Not-Quantified":
            return BusinessImpact.not_quantified(asset_id, scope)
        return BusinessImpact(
            asset_id=asset_id,
            impact_label="Operator-Provided",
            scope=scope,
            currency=payload.currency,
            unit=payload.unit,
            low=payload.low,
            high=payload.high,
            confidence=payload.confidence,
            source=payload.source or _OPERATOR_SOURCE,
            source_date=payload.source_date,
            region=payload.region,
            model_id=payload.model_id,
            version=payload.version,
            assumptions=payload.assumptions,
            limitations=payload.limitations,
            notes=payload.notes,
        )
    if not isinstance(payload, Mapping):
        raise BusinessImpactValidationError("operator impact must be an object")
    _ensure_safe_mapping(payload, "operator impact")
    allowed = set(BusinessImpact.__dataclass_fields__) | {"label"}
    _reject_unknown_fields(payload, allowed, "operator impact")
    data = {
        key: payload[key]
        for key in BusinessImpact.__dataclass_fields__
        if key in payload
    }
    raw_label = data.get("impact_label") or payload.get("label") or "Operator-Provided"
    if raw_label == "Not-Quantified":
        return BusinessImpact.not_quantified(asset_id, scope)
    data["asset_id"] = asset_id
    data["impact_label"] = "Operator-Provided"
    data["scope"] = scope
    if not data.get("source"):
        data["source"] = _OPERATOR_SOURCE
    try:
        return BusinessImpact(**data)
    except BusinessImpactError:
        raise
    except Exception as exc:
        raise BusinessImpactValidationError("operator impact is invalid") from exc


class BusinessImpactResolver:
    """Read-only resolver honoring operator context before local models."""

    def __init__(
        self,
        catalog: Optional[Any] = None,
        *,
        operator_contexts: Optional[Any] = None,
        model_assignments: Optional[Mapping[Any, Any]] = None,
    ) -> None:
        self.catalog = (
            load_cost_models()
            if catalog is None
            else catalog
            if isinstance(catalog, CostModelCatalog)
            else CostModelCatalog.from_value(catalog)
        )
        self._operator: Dict[Tuple[str, str], BusinessImpact] = {}
        self._model_ids: Dict[Tuple[str, str], str] = {}
        self._cache: Dict[Tuple[Any, ...], BusinessImpact] = {}
        self._hits = 0
        self._misses = 0
        self._invalidations = 0
        self._last_invalidation_reason = ""
        if operator_contexts is not None:
            self._load_operator_contexts(operator_contexts)
        if model_assignments is not None:
            if not isinstance(model_assignments, Mapping):
                raise BusinessImpactValidationError("model_assignments must be an object")
            for key, raw_model_id in model_assignments.items():
                asset_id, scope = self._assignment_key(key)
                if not isinstance(raw_model_id, str) or not raw_model_id.strip():
                    raise BusinessImpactValidationError("model id must be non-empty")
                self._model_ids[(asset_id, scope)] = raw_model_id.strip()

    @staticmethod
    def _assignment_key(key: Any) -> Tuple[str, str]:
        if isinstance(key, tuple) and len(key) == 2:
            asset_id = _text(key[0], "asset_id", maximum=256)
            scope = _optional_text(key[1], "scope", maximum=MAX_SCOPE_LENGTH)
            return asset_id, scope
        return _text(key, "asset_id", maximum=256), ""

    def _load_operator_contexts(self, contexts: Any) -> None:
        if isinstance(contexts, Mapping):
            for key, payload in contexts.items():
                asset_id, scope = self._assignment_key(key)
                if isinstance(payload, Mapping) and "scope" in payload:
                    scope = _optional_text(
                        payload.get("scope"),
                        "scope",
                        maximum=MAX_SCOPE_LENGTH,
                    )
                elif isinstance(payload, BusinessImpact) and payload.scope:
                    scope = payload.scope
                self._operator[(asset_id, scope)] = _impact_from_operator_payload(
                    asset_id, payload, scope=scope
                )
            return
        if isinstance(contexts, (str, bytes)) or not isinstance(contexts, Iterable):
            raise BusinessImpactValidationError("operator_contexts must be a mapping or list")
        for index, item in enumerate(contexts):
            if isinstance(item, BusinessImpact):
                asset_id = item.asset_id
                scope = item.scope
            elif isinstance(item, Mapping):
                asset_id = _text(
                    item.get("asset_id"),
                    f"operator_contexts[{index}].asset_id",
                    maximum=256,
                )
                scope = _optional_text(
                    item.get("scope", ""),
                    f"operator_contexts[{index}].scope",
                    maximum=MAX_SCOPE_LENGTH,
                )
            else:
                raise BusinessImpactValidationError(
                    f"operator_contexts[{index}] must be an object"
                )
            self._operator[(asset_id, scope)] = _impact_from_operator_payload(
                asset_id, item, scope=scope
            )

    @property
    def operator_context_count(self) -> int:
        return len(self._operator)

    @property
    def catalog_fingerprint(self) -> str:
        return self.catalog.fingerprint

    def set_catalog(self, catalog: Any) -> None:
        self.catalog = (
            catalog
            if isinstance(catalog, CostModelCatalog)
            else CostModelCatalog.from_value(catalog)
        )
        self.invalidate("model_catalog_changed")

    def register_operator_context(
        self,
        asset_id: Any,
        payload: Any,
        *,
        scope: str = "",
    ) -> BusinessImpact:
        asset = _text(asset_id, "asset_id", maximum=256)
        scoped = _optional_text(scope, "scope", maximum=MAX_SCOPE_LENGTH)
        if isinstance(payload, Mapping) and "scope" in payload and not scope:
            scoped = _optional_text(
                payload.get("scope"), "scope", maximum=MAX_SCOPE_LENGTH
            )
        impact = _impact_from_operator_payload(asset, payload, scope=scoped)
        self._operator[(asset, scoped)] = impact
        self.invalidate("operator_context_changed")
        return impact

    def assign_model(
        self,
        asset_id: Any,
        model_id: Any,
        *,
        scope: str = "",
    ) -> None:
        asset = _text(asset_id, "asset_id", maximum=256)
        scoped = _optional_text(scope, "scope", maximum=MAX_SCOPE_LENGTH)
        model = _text(model_id, "model_id", maximum=128)
        self._model_ids[(asset, scoped)] = model
        self.invalidate("model_assignment_changed")

    def invalidate(self, reason: str = "") -> None:
        self._cache.clear()
        self._invalidations += 1
        self._last_invalidation_reason = str(reason or "")

    def cache_stats(self) -> Dict[str, Any]:
        total = self._hits + self._misses
        return {
            "size": len(self._cache),
            "hits": self._hits,
            "misses": self._misses,
            "hit_rate": (float(self._hits) / total) if total else 0.0,
            "invalidations": self._invalidations,
            "last_invalidation_reason": self._last_invalidation_reason,
            "catalog_fingerprint": self.catalog_fingerprint,
        }

    @staticmethod
    def is_impact_bearing(node: Any) -> bool:
        return str(getattr(node, "type", "")) in IMPACT_BEARING_NODE_TYPES

    def resolve(
        self,
        asset_id: Any,
        scope: str = "",
        *,
        model_id: Optional[Any] = None,
        context: Optional[Any] = None,
        node: Optional[Any] = None,
    ) -> BusinessImpact:
        asset = _text(asset_id, "asset_id", maximum=256)
        scoped = _optional_text(scope, "scope", maximum=MAX_SCOPE_LENGTH)
        cache_key = (
            asset,
            scoped,
            None if model_id is None else str(model_id),
            "context" if context is not None else "",
            None if node is None else getattr(node, "id", ""),
            self.catalog_fingerprint,
        )
        if context is None and node is None:
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._hits += 1
                return cached
            self._misses += 1

        result: Optional[BusinessImpact]
        if context is not None:
            result = _impact_from_operator_payload(asset, context, scope=scoped)
        else:
            result = self._resolve_registered(asset, scoped)
        if result is None and node is not None and context is None:
            result = self._resolve_node_context(asset, scoped, node)
        if result is None:
            selected_model = model_id
            if selected_model is None:
                selected_model = self._model_for(asset, scoped)
            if selected_model is None and node is not None:
                properties = getattr(node, "properties", {})
                if isinstance(properties, Mapping):
                    selected_model = properties.get("model_id")
            model = self.catalog.get(selected_model)
            result = (
                BusinessImpact.not_quantified(asset, scoped)
                if model is None
                else model.to_impact(asset, scoped)
            )
        if context is None and node is None:
            self._cache[cache_key] = result
        return result

    def resolve_node(
        self,
        node: Any,
        scope: str = "",
        *,
        model_id: Optional[Any] = None,
    ) -> BusinessImpact:
        asset_id = _text(
            getattr(node, "id", None), "node.id", maximum=256
        )
        if not self.is_impact_bearing(node):
            return BusinessImpact.not_quantified(asset_id, scope)
        return self.resolve(
            asset_id,
            scope,
            model_id=model_id,
            node=node,
        )

    def _resolve_registered(
        self,
        asset_id: str,
        scope: str,
    ) -> Optional[BusinessImpact]:
        if scope:
            impact = self._operator.get((asset_id, scope))
            if impact is not None:
                return impact
        return self._operator.get((asset_id, ""))

    def _resolve_node_context(
        self,
        asset_id: str,
        scope: str,
        node: Any,
    ) -> Optional[BusinessImpact]:
        if not self.is_impact_bearing(node):
            return None
        properties = getattr(node, "properties", {})
        if not isinstance(properties, Mapping):
            return None
        for key in ("business_impact", "business_context"):
            raw = properties.get(key)
            if not isinstance(raw, Mapping):
                continue
            label = raw.get("impact_label") or raw.get("label")
            if label == "Not-Quantified":
                return BusinessImpact.not_quantified(asset_id, scope)
            if label == "Model-Based-Estimate":
                data = dict(raw)
                data["asset_id"] = asset_id
                data["scope"] = scope
                return BusinessImpact.from_value(data)
            return _impact_from_operator_payload(asset_id, raw, scope=scope)
        return None

    def _model_for(self, asset_id: str, scope: str) -> Optional[str]:
        if scope:
            assigned = self._model_ids.get((asset_id, scope))
            if assigned is not None:
                return assigned
        return self._model_ids.get((asset_id, ""))


@dataclass(frozen=True)
class ImpactCriterion:
    asset_id: str
    scope: str = ""
    impact_label: str = "Not-Quantified"
    source: str = ""
    source_date: str = ""
    region: str = ""
    currency: str = ""
    unit: str = ""
    model_id: str = ""
    model_version: str = ""
    low: Optional[float] = None
    high: Optional[float] = None
    confidence: Optional[float] = None
    assumptions: Tuple[str, ...] = ()
    limitations: Tuple[str, ...] = ()
    notes: str = ""
    score: Optional[float] = None
    weight: float = DEFAULT_IMPACT_WEIGHT
    weighted_score: Optional[float] = None
    applied: bool = False
    version: str = IMPACT_CRITERION_VERSION

    def __post_init__(self) -> None:
        impact = BusinessImpact(
            asset_id=self.asset_id,
            impact_label=self.impact_label,
            scope=self.scope,
            source=self.source,
            source_date=self.source_date,
            region=self.region,
            currency=self.currency,
            unit=self.unit,
            model_id=self.model_id,
            version=self.model_version,
            low=self.low,
            high=self.high,
            confidence=self.confidence,
            assumptions=self.assumptions,
            limitations=self.limitations,
            notes=self.notes,
        )
        weight = _number(self.weight, "weight", maximum=1.0)
        score = _optional_number(self.score, "score", maximum=1.0)
        weighted = _optional_number(self.weighted_score, "weighted_score", maximum=1.0)
        expected_score = impact.deterministic_score()
        if score is not None and expected_score != score:
            raise BusinessImpactValidationError("score does not match impact range")
        if score is None and weighted is not None:
            raise BusinessImpactValidationError("weighted_score requires score")
        if expected_score is not None and score is None:
            raise BusinessImpactValidationError("quantified score is required")
        expected_weighted = (
            None if score is None else round(float(score) * weight, 6)
        )
        if weighted is not None and (
            expected_weighted is None
            or abs(float(weighted) - expected_weighted) > 1e-9
        ):
            raise BusinessImpactValidationError(
                "weighted_score must equal score multiplied by weight"
            )
        if expected_weighted is not None and weighted is None:
            raise BusinessImpactValidationError("weighted_score is required")
        applied = self.applied
        if type(applied) is not bool:
            raise BusinessImpactValidationError("applied must be a boolean")
        if applied != (weighted is not None):
            raise BusinessImpactValidationError(
                "applied must match quantified weighted impact"
            )
        version = _text(self.version, "version", maximum=32)
        if version != IMPACT_CRITERION_VERSION:
            raise BusinessImpactValidationError(
                "unsupported impact criterion version"
            )
        object.__setattr__(self, "asset_id", impact.asset_id)
        object.__setattr__(self, "scope", impact.scope)
        object.__setattr__(self, "impact_label", impact.impact_label)
        object.__setattr__(self, "source", impact.source)
        object.__setattr__(self, "source_date", impact.source_date)
        object.__setattr__(self, "region", impact.region)
        object.__setattr__(self, "currency", impact.currency)
        object.__setattr__(self, "unit", impact.unit)
        object.__setattr__(self, "model_id", impact.model_id)
        object.__setattr__(self, "model_version", impact.version)
        object.__setattr__(self, "low", impact.low)
        object.__setattr__(self, "high", impact.high)
        object.__setattr__(self, "confidence", impact.confidence)
        object.__setattr__(self, "assumptions", impact.assumptions)
        object.__setattr__(self, "limitations", impact.limitations)
        object.__setattr__(self, "notes", impact.notes)
        object.__setattr__(self, "score", score)
        object.__setattr__(self, "weight", weight)
        object.__setattr__(self, "weighted_score", weighted)
        object.__setattr__(self, "applied", applied)
        object.__setattr__(self, "version", version)

    @classmethod
    def from_impact(
        cls,
        impact: BusinessImpact,
        *,
        weight: float = DEFAULT_IMPACT_WEIGHT,
    ) -> "ImpactCriterion":
        if not isinstance(impact, BusinessImpact):
            raise BusinessImpactValidationError("impact must be a BusinessImpact")
        parsed_weight = _number(weight, "weight", maximum=1.0)
        score = impact.deterministic_score()
        weighted = (
            None
            if score is None
            else round(float(score) * parsed_weight, 6)
        )
        return cls(
            asset_id=impact.asset_id,
            scope=impact.scope,
            impact_label=impact.impact_label,
            source=impact.source,
            source_date=impact.source_date,
            region=impact.region,
            currency=impact.currency,
            unit=impact.unit,
            model_id=impact.model_id,
            model_version=impact.version,
            low=impact.low,
            high=impact.high,
            confidence=impact.confidence,
            assumptions=impact.assumptions,
            limitations=impact.limitations,
            notes=impact.notes,
            score=score,
            weight=parsed_weight,
            weighted_score=weighted,
            applied=weighted is not None,
        )

    @classmethod
    def from_value(cls, value: Any) -> "ImpactCriterion":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise BusinessImpactValidationError("impact criterion must be an object")
        _ensure_safe_mapping(value, "impact criterion")
        allowed = set(cls.__dataclass_fields__)
        _reject_unknown_fields(value, allowed, "impact criterion")
        _require_fields(value, ("asset_id", "impact_label"), "impact criterion")
        cleaned = {key: value[key] for key in allowed if key in value}
        try:
            return cls(**cleaned)
        except BusinessImpactError:
            raise
        except Exception as exc:
            raise BusinessImpactValidationError("impact criterion is invalid") from exc

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "version": self.version,
            "asset_id": self.asset_id,
            "scope": self.scope,
            "impact_label": self.impact_label,
            "score": self.score,
            "weight": float(self.weight),
            "weighted_score": self.weighted_score,
            "applied": bool(self.applied),
        }
        for name in (
            "source",
            "source_date",
            "region",
            "currency",
            "unit",
            "model_id",
            "model_version",
            "notes",
        ):
            value = getattr(self, name)
            if value:
                payload[name] = value
        for name in ("low", "high", "confidence"):
            value = getattr(self, name)
            if value is not None:
                payload[name] = float(value)
        if self.assumptions:
            payload["assumptions"] = list(self.assumptions)
        if self.limitations:
            payload["limitations"] = list(self.limitations)
        return payload

    @property
    def quantified(self) -> bool:
        return self.score is not None

    @property
    def missing(self) -> bool:
        return self.score is None


@dataclass(frozen=True)
class ImpactWeightingTrace:
    weight: float = DEFAULT_IMPACT_WEIGHT
    catalog_fingerprint: str = ""
    target: Optional[ImpactCriterion] = None
    path: Tuple[ImpactCriterion, ...] = ()
    path_truncated: bool = False
    applied: bool = False
    version: str = IMPACT_TRACE_VERSION

    def __post_init__(self) -> None:
        weight = _number(self.weight, "weight", maximum=1.0)
        fingerprint = _optional_text(
            self.catalog_fingerprint, "catalog_fingerprint", maximum=128
        )
        target = self.target
        if target is not None:
            target = ImpactCriterion.from_value(target)
        raw_path = tuple(self.path)
        if len(raw_path) > MAX_TRACE_PATH_ITEMS:
            raise BusinessImpactValidationError("impact trace path has too many items")
        path = tuple(ImpactCriterion.from_value(item) for item in raw_path)
        if any(item.weight != weight for item in path):
            raise BusinessImpactValidationError(
                "impact trace path weights must match trace weight"
            )
        if target is not None and target.weight != weight:
            raise BusinessImpactValidationError(
                "impact trace target weight must match trace weight"
            )
        path_truncated = self.path_truncated
        if type(path_truncated) is not bool:
            raise BusinessImpactValidationError("path_truncated must be a boolean")
        if path_truncated and len(path) != MAX_TRACE_PATH_ITEMS:
            raise BusinessImpactValidationError(
                "truncated impact trace path must contain the bounded prefix"
            )
        criteria = ([target] if target is not None else []) + list(path)
        expected_applied = any(item.applied for item in criteria)
        applied = self.applied
        if type(applied) is not bool:
            raise BusinessImpactValidationError("applied must be a boolean")
        if applied != expected_applied:
            raise BusinessImpactValidationError(
                "applied must match criterion application"
            )
        version = _text(self.version, "version", maximum=32)
        if version != IMPACT_TRACE_VERSION:
            raise BusinessImpactValidationError(
                "unsupported impact weighting trace version"
            )
        object.__setattr__(self, "weight", weight)
        object.__setattr__(self, "catalog_fingerprint", fingerprint)
        object.__setattr__(self, "target", target)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "path_truncated", path_truncated)
        object.__setattr__(self, "applied", applied)
        object.__setattr__(self, "version", version)

    @classmethod
    def from_value(cls, value: Any) -> "ImpactWeightingTrace":
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise BusinessImpactValidationError("impact weighting trace must be an object")
        _ensure_safe_mapping(value, "impact weighting trace")
        allowed = set(cls.__dataclass_fields__)
        _reject_unknown_fields(value, allowed, "impact weighting trace")
        raw_path = value.get("path", ())
        if not isinstance(raw_path, (list, tuple)):
            raise BusinessImpactValidationError("impact trace path must be a list")
        raw_target = value.get("target")
        try:
            target = (
                None
                if raw_target is None
                else ImpactCriterion.from_value(raw_target)
            )
            path = tuple(ImpactCriterion.from_value(item) for item in raw_path)
            return cls(
                weight=value.get("weight", DEFAULT_IMPACT_WEIGHT),
                catalog_fingerprint=value.get("catalog_fingerprint", ""),
                target=target,
                path=path,
                path_truncated=value.get("path_truncated", False),
                applied=value.get("applied", False),
                version=value.get("version", IMPACT_TRACE_VERSION),
            )
        except BusinessImpactError:
            raise
        except Exception as exc:
            raise BusinessImpactValidationError(
                "impact weighting trace is invalid"
            ) from exc

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "weight": float(self.weight),
            "catalog_fingerprint": self.catalog_fingerprint,
            "target": None if self.target is None else self.target.to_dict(),
            "path": [item.to_dict() for item in self.path],
            "path_truncated": bool(self.path_truncated),
            "applied": bool(self.applied),
        }

    @property
    def criteria(self) -> Tuple[ImpactCriterion, ...]:
        target = () if self.target is None else (self.target,)
        return target + self.path

    @property
    def missing_required(self) -> Tuple[ImpactCriterion, ...]:
        return tuple(
            item
            for item in self.criteria
            if item.impact_label == "Not-Quantified"
            or (item.weight > 0.0 and item.weighted_score is None)
        )


@dataclass(frozen=True)
class BusinessImpactWeighting:
    resolver: BusinessImpactResolver = field(default_factory=BusinessImpactResolver)
    weight: float = DEFAULT_IMPACT_WEIGHT
    version: str = IMPACT_WEIGHTING_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.resolver, BusinessImpactResolver):
            raise BusinessImpactValidationError(
                "resolver must be a BusinessImpactResolver"
            )
        weight = _number(self.weight, "weight", maximum=1.0)
        version = _text(self.version, "version", maximum=32)
        if version != IMPACT_WEIGHTING_VERSION:
            raise BusinessImpactValidationError(
                "unsupported impact weighting version"
            )
        object.__setattr__(self, "weight", weight)
        object.__setattr__(self, "version", version)

    @property
    def catalog_fingerprint(self) -> str:
        return self.resolver.catalog_fingerprint

    @property
    def enabled(self) -> bool:
        return self.weight > 0.0

    def for_node(self, node: Any, scope: str = "") -> ImpactCriterion:
        impact = self.resolver.resolve_node(node, scope)
        return ImpactCriterion.from_impact(impact, weight=self.weight)

    def for_asset(
        self,
        asset_id: Any,
        scope: str = "",
        *,
        model_id: Optional[Any] = None,
        context: Optional[Any] = None,
    ) -> ImpactCriterion:
        impact = self.resolver.resolve(
            asset_id,
            scope,
            model_id=model_id,
            context=context,
        )
        return ImpactCriterion.from_impact(impact, weight=self.weight)

    def criterion_required(self, node: Any, criterion: ImpactCriterion) -> bool:
        if not self.enabled:
            return False
        return self.resolver.is_impact_bearing(node) and criterion.missing

    def trace(
        self,
        *,
        target: Optional[ImpactCriterion] = None,
        path: Iterable[ImpactCriterion] = (),
        path_truncated: bool = False,
    ) -> ImpactWeightingTrace:
        path_items = []
        for item in path:
            if not isinstance(item, ImpactCriterion):
                raise BusinessImpactValidationError(
                    "path criteria must be ImpactCriterion values"
                )
            path_items.append(item)
        if len(path_items) > MAX_TRACE_PATH_ITEMS:
            path_items = path_items[:MAX_TRACE_PATH_ITEMS]
            path_truncated = True
        return ImpactWeightingTrace(
            weight=self.weight,
            catalog_fingerprint=self.catalog_fingerprint,
            target=target,
            path=tuple(path_items),
            path_truncated=bool(path_truncated),
            applied=any(
                item.applied
                for item in ([] if target is None else [target]) + path_items
            ),
        )

    def weighted_impact(self, node: Any, scope: str = "") -> Optional[float]:
        criterion = self.for_node(node, scope=scope)
        return criterion.weighted_score

    def apply_to_inputs(
        self,
        inputs: Any,
        *,
        asset_id: str,
        scope: str = "",
        model_id: Optional[Any] = None,
        context: Optional[Any] = None,
    ) -> Tuple[Any, ImpactCriterion]:
        from dynamic_cost import CostInputs, CostUnavailableError

        if not isinstance(inputs, CostInputs):
            inputs = CostInputs.from_value(inputs)
        criterion = self.for_asset(
            asset_id,
            scope,
            model_id=model_id,
            context=context,
        )
        if not self.enabled:
            return inputs, criterion
        if criterion.weighted_score is None:
            raise CostUnavailableError(
                "business impact unavailable",
                reason="cost_unavailable",
                action_id=inputs.action_id,
            )
        combined = round(
            max(float(inputs.business_impact), float(criterion.weighted_score)),
            6,
        )
        if combined == inputs.business_impact:
            return inputs, criterion
        payload = inputs.to_dict()
        payload["business_impact"] = combined
        return CostInputs.from_value(payload), criterion


def coerce_business_impact_weighting(value: Any) -> Optional[BusinessImpactWeighting]:
    if value is None or value is False:
        return None
    if isinstance(value, BusinessImpactWeighting):
        return value
    if isinstance(value, BusinessImpactResolver):
        return BusinessImpactWeighting(resolver=value)
    if isinstance(value, Mapping):
        allowed = {
            "resolver",
            "catalog",
            "catalog_path",
            "operator_contexts",
            "model_assignments",
            "weight",
            "version",
        }
        unknown = sorted(str(key) for key in value if str(key) not in allowed)
        if unknown:
            raise BusinessImpactValidationError(
                f"unknown business impact weighting field: {unknown[0]}"
            )
        raw_resolver = value.get("resolver")
        resolver = raw_resolver if raw_resolver is not None else None
        if raw_resolver is not None and not isinstance(
            raw_resolver, BusinessImpactResolver
        ):
            raise BusinessImpactValidationError(
                "resolver must be a BusinessImpactResolver"
            )
        if resolver is None:
            catalog = value.get("catalog")
            if catalog is None and value.get("catalog_path") is not None:
                catalog = CostModelCatalog.from_path(value.get("catalog_path"))
            resolver = BusinessImpactResolver(
                catalog=catalog,
                operator_contexts=value.get("operator_contexts"),
                model_assignments=value.get("model_assignments"),
            )
        kwargs: Dict[str, Any] = {"resolver": resolver}
        if "weight" in value:
            kwargs["weight"] = value["weight"]
        if "version" in value:
            kwargs["version"] = value["version"]
        return BusinessImpactWeighting(**kwargs)
    raise BusinessImpactValidationError(
        "business impact weighting must be a weighting object or mapping"
    )


def resolve_business_impact(
    asset_id: Any,
    *,
    scope: str = "",
    context: Optional[Any] = None,
    resolver: Optional[BusinessImpactResolver] = None,
) -> BusinessImpact:
    active = resolver or BusinessImpactResolver()
    return active.resolve(asset_id, scope, context=context)


__all__ = [
    "BusinessImpact",
    "BusinessImpactError",
    "BusinessImpactLoadError",
    "BusinessImpactResolver",
    "BusinessImpactSecretError",
    "BusinessImpactValidationError",
    "BusinessImpactWeighting",
    "COST_MODELS_SCHEMA_VERSION",
    "CostModel",
    "CostModelCatalog",
    "DEFAULT_COST_MODELS_PATH",
    "DEFAULT_IMPACT_WEIGHT",
    "IMPACT_BEARING_NODE_TYPES",
    "IMPACT_LABELS",
    "ImpactCriterion",
    "ImpactWeightingTrace",
    "clear_cost_model_cache",
    "coerce_business_impact_weighting",
    "load_cost_models",
    "resolve_business_impact",
]
