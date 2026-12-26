#!/usr/bin/env python3
"""Allowlisted test adapters for compensation runner subprocess tests."""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from pathlib import Path

LEAK_SECRET = "sk-" + "a" * 24


class RoundTripAdapter:
    def capture(self, plan, target):
        return {
            "snapshot_ref": plan["snapshot_ref"],
            "state_hash": plan["expected_state_hash"],
        }

    def restore(self, plan, snapshot, target):
        return {"restored": True, "restore_ref": plan["restore_ref"]}

    def verify(self, plan, target, expected_state_hash):
        return {"verified": True, "state_hash": expected_state_hash}


class BlockedAdapter:
    def _block(self, plan):
        marker_dir = Path(plan["notes"])
        marker_dir.mkdir(parents=True, exist_ok=True)
        (marker_dir / "started").write_text("started", encoding="utf-8")
        heartbeat = marker_dir / "heartbeat"
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with heartbeat.open("ab") as handle:
                handle.write(b"x")
                handle.flush()
            time.sleep(0.05)
        (marker_dir / "finished").write_text("finished", encoding="utf-8")

    def capture(self, plan, target):
        self._block(plan)
        return {
            "snapshot_ref": plan["snapshot_ref"],
            "state_hash": plan["expected_state_hash"],
        }

    def restore(self, plan, snapshot, target):
        return {"restored": True, "restore_ref": plan["restore_ref"]}

    def verify(self, plan, target, expected_state_hash):
        return {"verified": True, "state_hash": expected_state_hash}


class BlockedTermIgnoringAdapter(BlockedAdapter):
    def _block(self, plan):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        super()._block(plan)


class MalformedAdapter:
    def capture(self, plan, target):
        sys.stdout.buffer.write(b"{not-json")
        sys.stdout.buffer.flush()
        os._exit(0)


class OversizeAdapter:
    def capture(self, plan, target):
        sys.stdout.buffer.write(b"{" + b"x" * 8192 + b"}")
        sys.stdout.buffer.flush()
        os._exit(0)


class CrashAdapter:
    def capture(self, plan, target):
        os._exit(9)


class SecretReturnAdapter:
    def capture(self, plan, target):
        return {
            "snapshot_ref": plan["snapshot_ref"],
            "state_hash": plan["expected_state_hash"],
            "token": LEAK_SECRET,
        }


class SecretErrorAdapter:
    def capture(self, plan, target):
        raise RuntimeError(f"adapter failure {LEAK_SECRET}")


class RawSecretAdapter:
    def capture(self, plan, target):
        payload = {
            "protocol": "pentx-compensation-runner/1",
            "ok": True,
            "result": {"token": LEAK_SECRET},
        }
        sys.stdout.buffer.write(
            json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        )
        sys.stdout.buffer.flush()
        os._exit(0)


class EnvProbeAdapter:
    def capture(self, plan, target):
        return {
            "snapshot_ref": plan["snapshot_ref"],
            "state_hash": plan["expected_state_hash"],
            "env_seen": "PENTX_RUNNER_TEST_SECRET" in os.environ,
            "env_value": os.environ.get("PENTX_RUNNER_TEST_SECRET", ""),
        }
