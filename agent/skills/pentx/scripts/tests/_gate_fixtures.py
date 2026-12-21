"""Shared signed-mandate fixtures for gate integration tests."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

from mandate import create_mandate, save_mandate
from risk_gate import compute_policy_hash

FIXTURE_KEY = "pentx-test-mandate-key-material-0123456789abcdef"
FIXTURE_MISSION_ID = "msn_test_fixture"
FIXTURE_MANDATE_ID = "mnd_test_fixture"
FIXTURE_NOW = "2026-01-01T00:00:00Z"
FIXTURE_EXPIRES = "2099-01-01T00:00:00Z"

FIXTURE_SCOPE_ROOTS = [
    {"value": "example.com", "mode": "active", "ephemeral": False},
    {"value": "other.test", "mode": "active", "ephemeral": False},
    {"value": "one.test", "mode": "active", "ephemeral": False},
    {"value": "two.test", "mode": "active", "ephemeral": False},
    {"value": "three.test", "mode": "active", "ephemeral": False},
    {"value": "192.168.1.0/24", "mode": "active", "ephemeral": False},
    {"value": "2001:db8::/32", "mode": "active", "ephemeral": False},
]


def fixture_mandate(**overrides: Any) -> Dict[str, Any]:
    values: Dict[str, Any] = {
        "key": FIXTURE_KEY,
        "mission_id": FIXTURE_MISSION_ID,
        "mandate_id": FIXTURE_MANDATE_ID,
        "now": FIXTURE_NOW,
        "expires_at": FIXTURE_EXPIRES,
        "scope_roots": [dict(item) for item in FIXTURE_SCOPE_ROOTS],
        "tier_limits": {"max_tier": 3},
        "budget": {
            "requests": 100000,
            "concurrency": 100,
            "detection_score_max": 1.0,
        },
        "policy_hash": compute_policy_hash(),
    }
    values.update(overrides)
    return create_mandate(**values)


def write_fixture_mandate(path: Any, **overrides: Any) -> Dict[str, Any]:
    payload = fixture_mandate(**overrides)
    save_mandate(payload, path)
    return payload


def write_fixture_key(path: Any) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(FIXTURE_KEY + "\n", encoding="utf-8")
    os.chmod(target, 0o600)
    return target
