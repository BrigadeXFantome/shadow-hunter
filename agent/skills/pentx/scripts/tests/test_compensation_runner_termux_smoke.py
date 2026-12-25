#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR / "lib"))

from compensation_runner import (
    EXECUTION_MODE_SUBPROCESS,
    build_compensation_runner,
    detect_runner_capabilities,
)


def smoke_plan():
    return {
        "compensation_id": "comp-runner-termux-smoke",
        "action_id": "EXPLOIT_OTHER",
        "strategy": "rollback",
        "snapshot_ref": "snapshot://termux-smoke",
        "restore_ref": "restore://termux-smoke",
        "verify_ref": "verify://termux-smoke",
        "timeout_seconds": 3.0,
        "expected_state_hash": "sha256:" + "b" * 64,
        "possible": True,
        "notes": "",
    }


class TermuxCompensationRunnerSmokeTest(unittest.TestCase):
    def test_termux_capability_report_has_no_kernel_specific_dependencies(self):
        capabilities = detect_runner_capabilities(
            env={
                "PREFIX": "/data/data/com.termux/files/usr",
                "TERMUX_VERSION": "0.118.0",
            },
            executable=sys.executable,
        )
        self.assertTrue(capabilities.termux_detected)
        self.assertTrue(capabilities.spawn_supported)
        self.assertTrue(capabilities.bounded_json_protocol)
        self.assertFalse(capabilities.requires_cgroups)
        self.assertFalse(capabilities.requires_prctl)
        self.assertEqual(capabilities.mode, EXECUTION_MODE_SUBPROCESS)

    def test_safe_noop_roundtrip_spawns_no_network_or_destructive_action(self):
        plan = smoke_plan()
        runner = build_compensation_runner()
        capture = runner.capture(plan, "127.0.0.1")
        self.assertEqual(
            capture.payload,
            {
                "snapshot_ref": "snapshot://termux-smoke",
                "state_hash": plan["expected_state_hash"],
            },
        )
        restore = runner.restore(plan, capture.payload, "127.0.0.1")
        self.assertEqual(
            restore.payload,
            {"restored": True, "restore_ref": "restore://termux-smoke"},
        )
        verify = runner.verify(
            plan, "127.0.0.1", plan["expected_state_hash"]
        )
        self.assertEqual(
            verify.payload,
            {"verified": True, "state_hash": plan["expected_state_hash"]},
        )
        for result in (capture, restore, verify):
            audit = result.audit_record()
            self.assertEqual(audit["execution_mode"], EXECUTION_MODE_SUBPROCESS)
            self.assertFalse(audit["explicit_opt_in"])
            self.assertFalse(audit["fallback_used"])
            self.assertEqual(audit["status"], "ok")


if __name__ == "__main__":
    unittest.main()
