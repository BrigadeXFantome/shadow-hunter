#!/usr/bin/env python3
import io
import json
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pentx
from _gate_fixtures import FIXTURE_KEY, write_fixture_key
from mandate import MandateMalformed, load_mandate, verify_mandate
from mandate_wizard import (
    MandateWizardCancelled,
    build_mandate_from_answers,
    create_mandate_interactive,
    default_policy_hash,
    normalize_answers,
    parse_ttl,
    run_questionnaire,
    summarize_mandate,
)
from risk_gate import compute_policy_hash


def wizard_answers():
    return {
        "goal": "RECON",
        "operator": "alice",
        "active_roots": "app.example.com",
        "passive_roots": "passive.example.com",
        "ephemeral_roots": "ephemeral.example.com",
        "excluded_roots": "skip.example.com",
        "max_tier": "2",
        "requests": "50",
        "concurrency": "2",
        "detection_score_max": "0.5",
        "critical_services": "payments, auth",
        "sensitive_data": "pii",
        "notes": "authorized lab",
        "autonomy_mode": "auto_pilot",
        "auto_scope_extension": "y",
        "auto_tier_escalation": "n",
        "auto_budget_adjustment": "y",
        "ttl": "2h",
    }


def interactive_rows(confirm="y"):
    return [
        "RECON",
        "alice",
        "app.example.com",
        "passive.example.com",
        "ephemeral.example.com",
        "skip.example.com",
        "2",
        "50",
        "2",
        "0.5",
        "payments, auth",
        "pii",
        "authorized lab",
        "auto_pilot",
        "y",
        "n",
        "y",
        "2h",
        confirm,
    ]


class MandateWizardTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.key_path = write_fixture_key(self.root / "mandate.key")

    def test_parse_ttl_accepts_units_and_seconds(self):
        self.assertEqual(parse_ttl("30m"), 1800.0)
        self.assertEqual(parse_ttl("2h"), 7200.0)
        self.assertEqual(parse_ttl("1d"), 86400.0)
        self.assertEqual(parse_ttl(120), 120.0)
        self.assertEqual(parse_ttl(""), 28800.0)
        for invalid in ("bad", "-1h", "0", "5x", True):
            with self.subTest(invalid=invalid):
                with self.assertRaises(MandateMalformed):
                    parse_ttl(invalid)

    def test_normalize_answers_builds_complete_mandate_inputs(self):
        normalized = normalize_answers(wizard_answers())

        self.assertEqual(normalized["operator"], "alice")
        self.assertEqual(normalized["goal"], "RECON")
        self.assertEqual(len(normalized["scope_roots"]), 3)
        modes = {item["value"]: (item["mode"], item["ephemeral"]) for item in normalized["scope_roots"]}
        self.assertEqual(modes["app.example.com"], ("active", False))
        self.assertEqual(modes["passive.example.com"], ("passive", False))
        self.assertEqual(modes["ephemeral.example.com"], ("active", True))
        self.assertEqual(normalized["scope_exclusions"], ["skip.example.com"])
        self.assertEqual(normalized["tier_limits"], {"max_tier": 2})
        self.assertEqual(normalized["budget"]["requests"], 50)
        self.assertEqual(normalized["autonomy"]["mode"], "auto_pilot")
        self.assertTrue(normalized["autonomy"]["auto_approval"]["scope_extension_within_root"])
        self.assertFalse(normalized["autonomy"]["auto_approval"]["tier_escalation_within_max"])
        self.assertEqual(normalized["context"]["business"]["critical_services"], ["payments", "auth"])
        self.assertEqual(normalized["ttl_seconds"], 7200.0)

    def test_normalize_answers_alias_modes_and_empty_optional_context(self):
        answers = {
            "active_roots": ["app.example.com"],
            "autonomy_mode": "assisted",
            "max_tier": 0,
            "requests": 1,
            "concurrency": 1,
            "detection_score_max": 0,
            "ttl": "60",
        }
        normalized = normalize_answers(answers)
        self.assertEqual(normalized["autonomy"]["mode"], "co_pilot")
        self.assertNotIn("context", normalized)
        self.assertNotIn("scope_exclusions", normalized)
        self.assertEqual(normalize_answers({**answers, "autonomy_mode": "autopilot"})["autonomy"]["mode"], "auto_pilot")
        self.assertEqual(normalize_answers({**answers, "autonomy_mode": "full"})["autonomy"]["mode"], "auto_pilot")

    def test_normalize_answers_rejects_invalid_inputs(self):
        base = wizard_answers()
        cases = [
            {"active_roots": "", "passive_roots": "", "ephemeral_roots": ""},
            {"active_roots": "app.example.com, app.example.com"},
            {"active_roots": "dup.example.com", "passive_roots": "dup.example.com"},
            {"active_roots": "same.example.com", "excluded_roots": "same.example.com"},
            {"max_tier": 4},
            {"requests": 0},
            {"concurrency": 0},
            {"detection_score_max": 1.5},
            {"detection_score_max": True},
            {"autonomy_mode": "mystery"},
            {"auto_scope_extension": "maybe"},
            {"ttl": "nope"},
            {"goal": "  "},
            {"operator": "  "},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(MandateMalformed):
                    normalize_answers({**base, **overrides})
        with self.assertRaises(MandateMalformed):
            normalize_answers(  # type: ignore[arg-type]
                "not-a-mapping"
            )

    def test_normalize_answers_rejects_bad_root(self):
        with self.assertRaises(MandateMalformed):
            normalize_answers({**wizard_answers(), "active_roots": "not a valid host !!"})
        with self.assertRaises(MandateMalformed):
            normalize_answers({**wizard_answers(), "excluded_roots": "bad host !!"})

    def test_default_policy_hash_matches_gate_policy(self):
        self.assertEqual(default_policy_hash(), compute_policy_hash())

    def test_build_mandate_from_answers_signs_and_verifies(self):
        payload = build_mandate_from_answers(
            wizard_answers(),
            key_path=self.key_path,
            now="2026-01-01T00:00:00Z",
        )

        verified = verify_mandate(
            payload,
            key_path=self.key_path,
            now="2026-01-01T00:01:00Z",
            policy_hash=payload["policy_hash"],
        )
        self.assertEqual(verified.operator, "alice")
        self.assertEqual(verified.autonomy["mode"], "auto_pilot")
        self.assertEqual(verified.scope_exclusions, ["skip.example.com"])
        self.assertEqual(payload["context"]["notes"], "authorized lab")

    def test_questionnaire_collects_answers_and_prints_phases(self):
        rows = iter(interactive_rows())
        out = []
        answers = run_questionnaire(input_fn=lambda _prompt: next(rows), output=out.append)

        self.assertEqual(answers["goal"], "RECON")
        self.assertEqual(answers["active_roots"], "app.example.com")
        self.assertEqual(answers["ttl"], "2h")
        text = "\n".join(out)
        for phase in ("PHASE 1/4", "PHASE 2/4", "PHASE 3/4", "PHASE 4/4"):
            self.assertIn(phase, text)
        self.assertIn("Objectif de la mission", text)
        self.assertIn("y", text)

    def test_interactive_creation_saves_signed_mandate_with_0600(self):
        rows = iter(interactive_rows())
        out = []
        mandate_path = self.root / "interactive.json"
        payload, target = create_mandate_interactive(
            key_path=self.key_path,
            mandate_path=mandate_path,
            input_fn=lambda _prompt: next(rows),
            output=out.append,
            now="2026-01-01T00:00:00Z",
        )

        self.assertEqual(target, mandate_path)
        self.assertEqual(stat.S_IMODE(mandate_path.stat().st_mode), 0o600)
        sheet = "\n".join(out)
        self.assertIn("FICHE DE MANDAT", sheet)
        self.assertIn("app.example.com", sheet)
        self.assertIn("Mandate created at", sheet)
        stored = load_mandate(mandate_path)
        self.assertEqual(stored["mandate_id"], payload["mandate_id"])
        verify_mandate(
            stored,
            key_path=self.key_path,
            now="2026-01-01T00:01:00Z",
            policy_hash=stored["policy_hash"],
        )

    def test_interactive_creation_can_be_cancelled(self):
        rows = iter(interactive_rows(confirm="n"))
        mandate_path = self.root / "cancelled.json"
        with self.assertRaises(MandateWizardCancelled):
            create_mandate_interactive(
                key_path=self.key_path,
                mandate_path=mandate_path,
                input_fn=lambda _prompt: next(rows),
                output=lambda _line: None,
            )
        self.assertFalse(mandate_path.exists())

    def test_questionnaire_eof_is_cancelled(self):
        def no_input(_prompt):
            raise EOFError()

        with self.assertRaises(MandateWizardCancelled):
            create_mandate_interactive(
                key_path=self.key_path,
                mandate_path=self.root / "eof.json",
                input_fn=no_input,
                output=lambda _line: None,
            )

    def test_summarize_mandate_handles_all_sections(self):
        payload = {
            "goal": "RECON",
            "operator": "alice",
            "scope_roots": [
                {"value": "a.test", "mode": "active", "ephemeral": False},
                {"value": "b.test", "mode": "passive", "ephemeral": False},
                {"value": "c.test", "mode": "active", "ephemeral": True},
            ],
            "scope_exclusions": ["skip.test"],
            "tier_limits": {"max_tier": 2},
            "budget": {"requests": 10},
            "autonomy": {"mode": "co_pilot"},
            "expires_at": "2099-01-01T00:00:00Z",
        }
        text = summarize_mandate(payload)
        self.assertIn("Périmètre actif : a.test", text)
        self.assertIn("Périmètre passif: b.test", text)
        self.assertIn("Ephemeral       : c.test", text)
        self.assertIn("Exclusions      : skip.test", text)
        self.assertIn("Tier max        : T2", text)
        self.assertIn("Autonomie       : co_pilot", text)

    def test_cli_create_from_answers_file(self):
        answers_path = self.root / "answers.json"
        answers_path.write_text(json.dumps(wizard_answers()), encoding="utf-8")
        mandate_path = self.root / "cli.json"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = pentx.run_mandate_cli(
                [
                    "create",
                    "--mandate-file",
                    str(mandate_path),
                    "--key-file",
                    str(self.key_path),
                    "--answers-file",
                    str(answers_path),
                    "--json",
                ]
            )
        self.assertEqual(code, 0, stderr.getvalue())
        body = json.loads(stdout.getvalue())
        self.assertEqual(body["status"], "created")
        self.assertEqual(body["operator"], "alice")
        self.assertTrue(mandate_path.exists())

    def test_cli_create_from_answers_file_rejects_non_object(self):
        answers_path = self.root / "answers.json"
        answers_path.write_text("[]", encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = pentx.run_mandate_cli(
                [
                    "create",
                    "--mandate-file",
                    str(self.root / "bad.json"),
                    "--key-file",
                    str(self.key_path),
                    "--answers-file",
                    str(answers_path),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("JSON object", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
