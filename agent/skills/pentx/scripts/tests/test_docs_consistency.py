#!/usr/bin/env python3
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path
from urllib.parse import unquote

SKILL_ROOT = Path(__file__).resolve().parents[2]
DOCS_ROOT = SKILL_ROOT / "docs"
ADR_DIR = DOCS_ROOT / "adr"
PLAN_DIR = DOCS_ROOT / "plan"
SCRIPTS_DIR = SKILL_ROOT / "scripts"
REPO_ROOT = SKILL_ROOT.parents[2]
PR_TEMPLATE = REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"

REQUIRED_FILES = (
    SKILL_ROOT / "README.md",
    SKILL_ROOT / "SKILL.md",
    SKILL_ROOT / "CHANGELOG.md",
    DOCS_ROOT / "README.md",
    DOCS_ROOT / "VISION.md",
    DOCS_ROOT / "GLOSSARY.md",
    DOCS_ROOT / "adr" / "README.md",
    DOCS_ROOT / "design" / "architecture.md",
    DOCS_ROOT / "design" / "threat-model.md",
    DOCS_ROOT / "plan" / "README.md",
    DOCS_ROOT / "plan" / "status.md",
    DOCS_ROOT / "plan" / "backlog.md",
    DOCS_ROOT / "plan" / "acceptance-criteria.md",
    DOCS_ROOT / "plan" / "risks.md",
    DOCS_ROOT / "dev" / "contributing.md",
    DOCS_ROOT / "dev" / "testing.md",
    DOCS_ROOT / "dev" / "release.md",
    DOCS_ROOT / "dev" / "security-review.md",
    PR_TEMPLATE,
)

_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_INLINE_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\n]+)\)")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_ADR_FILE_RE = re.compile(r"^(\d{4})-[a-z0-9-]+\.md$")


def _collapsed(text: str) -> str:
    text = re.sub(r"(?m)^\s*>\s?", "", text)
    text = text.replace("`", "")
    return " ".join(text.split())


def _python_constant(path: Path, name: str):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
            value = node.value
        if any(isinstance(target, ast.Name) and target.id == name for target in targets):
            if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mult):
                left = ast.literal_eval(value.left)
                right = ast.literal_eval(value.right)
                return left * right
            return ast.literal_eval(value)
    raise AssertionError(f"constant {name!r} not found in {path}")


def _markdown_files() -> list[Path]:
    ignored = {".venv", "output", "__pycache__"}
    return sorted(
        path
        for path in SKILL_ROOT.rglob("*.md")
        if not any(part in ignored for part in path.relative_to(SKILL_ROOT).parts)
    )


def _relative_links(markdown: Path) -> list[tuple[str, int]]:
    text = markdown.read_text(encoding="utf-8")
    text = _FENCED_CODE_RE.sub("", text)
    text = _INLINE_CODE_RE.sub("", text)
    links = []
    for match in _INLINE_LINK_RE.finditer(text):
        raw = match.group(1).strip()
        if raw.startswith("<") and ">" in raw:
            raw = raw[1 : raw.index(">")]
        else:
            raw = raw.split()[0]
        target = raw.split("#", 1)[0].split("?", 1)[0]
        if not target or _SCHEME_RE.match(target) or target.startswith("//"):
            continue
        target = unquote(target)
        line_number = text.count("\n", 0, match.start()) + 1
        links.append((target, line_number))
    return links


class DocumentationLinksTests(unittest.TestCase):
    def test_relative_markdown_links_resolve(self):
        failures = []
        checked = 0
        for markdown in _markdown_files():
            for target, line_number in _relative_links(markdown):
                checked += 1
                if target.startswith("/"):
                    failures.append(
                        f"{markdown.relative_to(SKILL_ROOT)}:{line_number}: "
                        f"absolute link {target!r}"
                    )
                    continue
                candidate = (markdown.parent / target).resolve()
                if not candidate.is_relative_to(REPO_ROOT):
                    failures.append(
                        f"{markdown.relative_to(SKILL_ROOT)}:{line_number}: "
                        f"link escapes repository {target!r}"
                    )
                    continue
                if not candidate.exists():
                    failures.append(
                        f"{markdown.relative_to(SKILL_ROOT)}:{line_number}: "
                        f"missing target {target!r}"
                    )
        self.assertGreaterEqual(checked, 100)
        self.assertEqual(failures, [], "\n".join(failures))

    def test_required_canonical_documents_exist(self):
        for path in REQUIRED_FILES:
            with self.subTest(path=path.relative_to(REPO_ROOT)):
                self.assertTrue(path.is_file(), f"missing required document {path}")
                self.assertGreater(path.stat().st_size, 0)

    def test_adr_index_and_french_summaries_are_complete(self):
        adr_files = sorted(
            path
            for path in ADR_DIR.iterdir()
            if path.is_file() and _ADR_FILE_RE.match(path.name)
        )
        adr_ids = {_ADR_FILE_RE.match(path.name).group(1) for path in adr_files}
        index = (ADR_DIR / "README.md").read_text(encoding="utf-8")
        plan_index = (PLAN_DIR / "README.md").read_text(encoding="utf-8")

        for adr_id in sorted(adr_ids):
            with self.subTest(adr=adr_id):
                adr_path = next(path for path in adr_files if path.name.startswith(adr_id))
                self.assertIn(adr_path.name, index)
                summary = PLAN_DIR / f"adr-{adr_id}-summary.md"
                self.assertTrue(summary.is_file(), f"missing French summary for ADR-{adr_id}")
                self.assertIn(f"adr-{adr_id}-summary.md", index)
                self.assertIn(f"adr-{adr_id}-summary.md", plan_index)

        for summary in sorted(PLAN_DIR.glob("adr-*-summary.md")):
            with self.subTest(summary=summary.name):
                match = re.fullmatch(r"adr-(\d{4})-summary\.md", summary.name)
                self.assertIsNotNone(match, f"invalid summary filename {summary.name}")
                self.assertIn(match.group(1), adr_ids)


class DocumentationClaimsTests(unittest.TestCase):
    def test_benchmark_defaults_match_testing_documentation(self):
        benchmark = SCRIPTS_DIR / "benchmark_graph.py"
        samples = _python_constant(benchmark, "DEFAULT_SAMPLES")
        warmups = _python_constant(benchmark, "DEFAULT_WARMUPS")
        nodes = _python_constant(benchmark, "DEFAULT_NODES")
        edges = _python_constant(benchmark, "DEFAULT_EDGES")
        testing = _collapsed((DOCS_ROOT / "dev" / "testing.md").read_text(encoding="utf-8"))
        self.assertIn(f"runs {samples} measured samples after {warmups} unmeasured warm-ups", testing)
        self.assertIn(f"{nodes // 1000}k/{edges // 1000}k synthetic snapshots", testing)

    def test_performance_budgets_match_documented_contracts(self):
        performance = SCRIPTS_DIR / "lib" / "graph_performance.py"
        ci_budget = _python_constant(performance, "CI_GRAPH_LOAD_PLAN_BUDGET_MS")
        termux_budget = _python_constant(performance, "TERMUX_GRAPH_LOAD_PLAN_BUDGET_MS")
        planner_budget = _python_constant(performance, "PLANNER_DECISION_BUDGET_MS")
        gate_budget = _python_constant(performance, "GATE_DECISION_BUDGET_MS")

        acceptance = _collapsed(
            (DOCS_ROOT / "plan" / "acceptance-criteria.md").read_text(encoding="utf-8")
        )
        testing = _collapsed((DOCS_ROOT / "dev" / "testing.md").read_text(encoding="utf-8"))
        self.assertIn(f"CI p95 < {ci_budget:g} ms", acceptance)
        self.assertIn(f"Termux p95 < {termux_budget:,.0f} ms".replace(",", " "), acceptance)
        self.assertIn(f"Gate sans réseau : p95 < {gate_budget:g} ms", acceptance)
        self.assertIn(f"Décision planner : p95 < {planner_budget:g} ms", acceptance)
        self.assertIn(f"{ci_budget:g} ms CI budget", testing)
        self.assertIn(f"{termux_budget:,.0f} ms when Termux is detected", testing)

    def test_unavailable_cli_flags_match_documentation(self):
        runtime = (SCRIPTS_DIR / "pentx.py").read_text(encoding="utf-8")
        readme = _collapsed((SKILL_ROOT / "README.md").read_text(encoding="utf-8"))
        skill = _collapsed((SKILL_ROOT / "SKILL.md").read_text(encoding="utf-8"))
        self.assertIn(
            "--swarm and --obscura are unavailable and rejected with exit code 2",
            skill,
        )
        for flag in ("--swarm", "--obscura"):
            message = (
                f"{flag} is unavailable: the swarm orchestrator module is not installed"
                if flag == "--swarm"
                else f"{flag} is unavailable: the obscura wrapper is not installed"
            )
            with self.subTest(flag=flag):
                self.assertIn(message, runtime)
                self.assertIn(message, readme)
                self.assertIn("exit code 2", readme)

    def test_pr_template_requires_documentation_claim_check(self):
        template = _collapsed(PR_TEMPLATE.read_text(encoding="utf-8"))
        self.assertIn("Design/plan/status updated", template)
        self.assertIn("Links valid", template)
        self.assertIn("D6 guardrail", template)

    def test_findings_schema_v3_documentation_matches_runtime_contract(self):
        schema = SCRIPTS_DIR / "lib" / "findings_schema.py"
        version = _python_constant(schema, "SCHEMA_VERSION")
        legacy = _python_constant(schema, "LEGACY_SCHEMA_VERSION")
        supported = _python_constant(schema, "SUPPORTED_SCHEMA_VERSIONS")
        modes = _python_constant(schema, "ENGAGEMENT_MODES")
        forbidden = _python_constant(schema, "FORBIDDEN_ARTIFACT_CHAIN_FIELDS")
        self.assertEqual(version, 3)
        self.assertEqual(legacy, 2)
        self.assertEqual(supported, (1, 2, 3))
        self.assertEqual(modes, ("client", "lab", "ctf"))

        adr = _collapsed(
            (ADR_DIR / "0017-findings-schema-v3-engagement-mode-and-evidence-audit.md")
            .read_text(encoding="utf-8")
        )
        summary = _collapsed(
            (PLAN_DIR / "adr-0017-summary.md").read_text(encoding="utf-8")
        )
        data_model = _collapsed((DOCS_ROOT / "design" / "data-model.md").read_text(encoding="utf-8"))
        self.assertRegex(adr, r"Amends:\*{0,2} ADR-0016")
        for text in (adr, summary, data_model):
            with self.subTest(document=text[:40]):
                self.assertIn(f"SCHEMA_VERSION = {version}", text)
                self.assertIn("engagement_mode", text)
                for mode in modes:
                    self.assertIn(mode, text)
        modes_literal = "(" + ", ".join(f'"{mode}"' for mode in modes) + ")"
        for text in (adr, data_model):
            with self.subTest(schema_contract=text[:40]):
                self.assertIn(f"LEGACY_SCHEMA_VERSION = {legacy}", text)
                self.assertIn(f"SUPPORTED_SCHEMA_VERSIONS = {supported}", text)
                self.assertIn(f"ENGAGEMENT_MODES = {modes_literal}", text)
        for field in forbidden:
            with self.subTest(forbidden_field=field):
                self.assertIn(field, adr)
        self.assertIn("versions greater than 3 MUST fail closed", adr)
        self.assertIn("MUST NOT invent or backfill engagement_mode", adr)
        self.assertIn("engagement_mode conflict", adr)
        self.assertNotIn("engagement_mode is not required in artifacts", data_model)
        self.assertNotIn("SCHEMA_VERSION remains 2", data_model)

    def test_evidence_audit_journal_documentation_matches_runtime_contract(self):
        audit = SCRIPTS_DIR / "lib" / "audit_journal.py"
        version = _python_constant(audit, "SCHEMA_VERSION")
        filename = _python_constant(audit, "AUDIT_FILENAME")
        genesis = _python_constant(audit, "GENESIS_HASH")
        self.assertEqual(version, 1)
        self.assertEqual(filename, "evidence_audit.jsonl")
        self.assertEqual(genesis, "0" * 64)

        adr = _collapsed(
            (ADR_DIR / "0017-findings-schema-v3-engagement-mode-and-evidence-audit.md")
            .read_text(encoding="utf-8")
        )
        summary = _collapsed(
            (PLAN_DIR / "adr-0017-summary.md").read_text(encoding="utf-8")
        )
        data_model = _collapsed(
            (DOCS_ROOT / "design" / "data-model.md").read_text(encoding="utf-8")
        )
        interfaces = _collapsed(
            (DOCS_ROOT / "design" / "interfaces.md").read_text(encoding="utf-8")
        )
        reporting = _collapsed(
            (DOCS_ROOT / "design" / "reporting.md").read_text(encoding="utf-8")
        )
        for text in (adr, summary, data_model, interfaces, reporting):
            with self.subTest(document=text[:40]):
                self.assertIn(filename, text)
        for text in (adr, summary, data_model):
            with self.subTest(contract=text[:40]):
                self.assertIn(f"SCHEMA_VERSION = {version}", text)
                self.assertIn("GENESIS_HASH", text)
        self.assertIn(f'AUDIT_FILENAME = "{filename}"', adr)
        self.assertIn('GENESIS_HASH = "0" * 64', adr)
        self.assertIn("MUST NOT create evidence_audit.jsonl or retention.jsonl", adr)
        self.assertIn("failed audit append prevents the related write or deletion", adr)
        for field in (
            "raw_output",
            "payload",
            "headers",
            "cookies",
            "poc_request",
            "password",
            "secret",
            "stderr",
        ):
            with self.subTest(forbidden_detail=field):
                self.assertIn(field, adr)
                self.assertIn(field, data_model)
        for event in (
            "artifact_stored",
            "artifact_refreshed",
            "artifact_prune_intent",
            "artifact_pruned",
            "proposal_prune_intent",
            "proposal_pruned",
        ):
            with self.subTest(event=event):
                self.assertIn(event, adr)
                self.assertIn(event, data_model)
                self.assertIn(event, interfaces)

    def test_d5_architecture_adrs_and_alignment(self):
        expectations = (
            (
                "0018",
                "0018-d5-post-d4-architecture-decision-and-performance-matrix.md",
                "Accepted",
                "Accepté",
            ),
            (
                "0019",
                "0019-versioned-evolving-scope-and-scope-propose.md",
                "Accepted",
                "Accepté",
            ),
            (
                "0020",
                "0020-mandatory-traffic-proxy-and-replayable-evidence.md",
                "Accepted",
                "Accepté",
            ),
            (
                "0021",
                "0021-sandboxed-shell-kali-execution-contract.md",
                "Accepted",
                "Accepté",
            ),
            (
                "0022",
                "0022-two-stage-dynamic-tools-skills-mcp-promotion.md",
                "Proposed",
                "Proposé",
            ),
            (
                "0023",
                "0023-persistent-event-driven-planner.md",
                "Proposed",
                "Proposé",
            ),
            (
                "0024",
                "0024-bounded-hierarchical-orchestration.md",
                "Proposed",
                "Proposé",
            ),
            (
                "0025",
                "0025-adaptive-execution-profiles.md",
                "Accepted",
                "Accepté",
            ),
        )
        required_sections = (
            "Context and problem statement",
            "Decision drivers",
            "Considered options",
            "Decision outcome",
            "Consequences",
            "Security and operational impact",
            "Compliance tests",
            "Links",
        )
        adr_index = (ADR_DIR / "README.md").read_text(encoding="utf-8")
        plan_index = (PLAN_DIR / "README.md").read_text(encoding="utf-8")
        adr_text = {}
        for adr_id, filename, status, french_status in expectations:
            with self.subTest(adr=adr_id):
                path = ADR_DIR / filename
                self.assertTrue(path.is_file(), f"missing D5 ADR {filename}")
                text = path.read_text(encoding="utf-8")
                adr_text[adr_id] = _collapsed(text)
                self.assertIn(f"- **Status:** {status}", text)
                for section in required_sections:
                    self.assertIn(f"## {section}", text)
                rows = [
                    line
                    for line in adr_index.splitlines()
                    if filename in line
                ]
                self.assertEqual(len(rows), 1, f"missing ADR index row for {filename}")
                self.assertIn(f"| {status} |", rows[0])
                self.assertIn(f"adr-{adr_id}-summary.md", rows[0])
                self.assertIn(filename, plan_index)
                summary = PLAN_DIR / f"adr-{adr_id}-summary.md"
                self.assertTrue(summary.is_file())
                summary_text = _collapsed(summary.read_text(encoding="utf-8"))
                self.assertIn(f"ADR-{adr_id}", summary_text)
                self.assertIn("Statut :", summary_text)
                self.assertIn(french_status, summary_text)

        for adr_id in ("0022", "0023", "0024"):
            with self.subTest(deferred_adr=adr_id):
                self.assertIn("not implemented / deferred", adr_text[adr_id])
                summary = _collapsed(
                    (PLAN_DIR / f"adr-{adr_id}-summary.md").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertIn("non implémenté / différé", summary)

        adr18 = adr_text["0018"]
        for item in ("E2a", "E2b", "E3a", "E3b", "E1", "E4"):
            with self.subTest(matrix_item=item):
                self.assertIn(item, adr18)
        for risk in ("R-22", "R-23", "R-24", "R-25", "R-26", "R-27", "R-28"):
            with self.subTest(risk=risk):
                self.assertIn(risk, adr18)
        for required in (
            "D2c remains deferred",
            "ADR-0012 budgets remain unchanged",
            "p95 < 20 ms",
            "p95 < 100 ms",
            "750 ms CI",
            "1,000 ms Termux",
            "docs-only",
        ):
            with self.subTest(adr18_requirement=required):
                self.assertIn(required, adr18)

        contracts = {
            "0019": (
                "scope.propose",
                "immutable",
                "asynchronous operator approval",
                "denylist",
                "compare-and-swap",
                "p95 < 20 ms",
            ),
            "0020": (
                "p95 < 50 ms",
                "p95 < 150 ms",
                "20 measured samples after 2 warm-ups",
                "TLS",
                "D2c deferred",
                "ADR-0012",
            ),
            "0021": (
                "ephemeral",
                "read-only",
                "container daemon socket",
                "no host fallback",
                "ADR-0014",
            ),
            "0022": (
                "Stage 1",
                "Stage 2",
                "no runtime dynamic import",
                "revocation",
                "MCP",
            ),
            "0023": (
                "event-sourced",
                "deterministic",
                "single-writer",
                "Integrity-Error",
                "p95 < 100 ms",
                "no network",
            ),
            "0024": (
                "MAX_DEPTH = 2",
                "MAX_FANOUT = 4",
                "MAX_TOTAL_NODES = 21",
                "MAX_ACTIVE_WORKERS = 4",
                "DEFAULT_WORKER_LEASE_TTL = 30 s",
                "MAX_WORKER_LEASE_TTL = 300 s",
                "DEFAULT_WORK_ITEM_TIMEOUT = 60 s",
                "MAX_WORK_ITEM_TIMEOUT = 300 s",
                "no open-ended swarm",
            ),
            "0025": (
                "local_constrained",
                "non-sandboxed",
                "local-process-group",
                "isolated-container",
                "remote-deferred",
                "no silent fallback",
                "ADR-0021",
            ),
        }
        for adr_id, fragments in contracts.items():
            for fragment in fragments:
                with self.subTest(adr=adr_id, fragment=fragment):
                    self.assertIn(fragment, adr_text[adr_id])

        documents = (
            DOCS_ROOT / "plan" / "status.md",
            DOCS_ROOT / "plan" / "README.md",
            DOCS_ROOT / "plan" / "backlog.md",
            DOCS_ROOT / "plan" / "acceptance-criteria.md",
            DOCS_ROOT / "plan" / "risks.md",
            DOCS_ROOT / "plan" / "implementation-plan.md",
            DOCS_ROOT / "design" / "architecture.md",
            DOCS_ROOT / "design" / "interfaces.md",
            DOCS_ROOT / "design" / "threat-model.md",
            DOCS_ROOT / "dev" / "testing.md",
        )
        for document in documents:
            with self.subTest(document=document.relative_to(REPO_ROOT)):
                text = _collapsed(document.read_text(encoding="utf-8"))
                self.assertIn("D5", text)
                for adr_id in ("0018", "0019", "0024"):
                    self.assertIn(adr_id, text)
                self.assertNotIn("main est à c349a54", text)
                self.assertNotIn("main is at c349a54", text)

        current_documents = (
            DOCS_ROOT / "README.md",
            DOCS_ROOT / "VISION.md",
            DOCS_ROOT / "plan" / "status.md",
            DOCS_ROOT / "plan" / "README.md",
            DOCS_ROOT / "plan" / "backlog.md",
            DOCS_ROOT / "plan" / "acceptance-criteria.md",
            DOCS_ROOT / "plan" / "risks.md",
            DOCS_ROOT / "plan" / "implementation-plan.md",
            DOCS_ROOT / "design" / "interfaces.md",
            DOCS_ROOT / "dev" / "testing.md",
            DOCS_ROOT / "dev" / "release.md",
            DOCS_ROOT / "dev" / "legacy-wrapper-harness.md",
            DOCS_ROOT / "dev" / "d3c-coverage-report.md",
            DOCS_ROOT / "plan" / "adr-0013-summary.md",
        )
        for document in current_documents:
            with self.subTest(current_status=document.relative_to(REPO_ROOT)):
                self.assertIn(
                    "8bc510e",
                    _collapsed(document.read_text(encoding="utf-8")),
                )

    def test_lot3_documents_reference_adr_0017(self):
        documents = (
            REPO_ROOT / "README.md",
            SKILL_ROOT / "README.md",
            SKILL_ROOT / "SKILL.md",
            SKILL_ROOT / "CHANGELOG.md",
            DOCS_ROOT / "README.md",
            DOCS_ROOT / "design" / "data-model.md",
            DOCS_ROOT / "design" / "reporting.md",
            DOCS_ROOT / "design" / "interfaces.md",
            DOCS_ROOT / "design" / "architecture.md",
            DOCS_ROOT / "plan" / "README.md",
            DOCS_ROOT / "plan" / "status.md",
            DOCS_ROOT / "plan" / "backlog.md",
            DOCS_ROOT / "plan" / "risks.md",
            DOCS_ROOT / "plan" / "acceptance-criteria.md",
            DOCS_ROOT / "plan" / "adr-0017-summary.md",
            DOCS_ROOT / "dev" / "testing.md",
            DOCS_ROOT / "dev" / "release.md",
            ADR_DIR / "0017-findings-schema-v3-engagement-mode-and-evidence-audit.md",
        )
        for document in documents:
            with self.subTest(document=document.relative_to(REPO_ROOT)):
                self.assertIn(
                    "0017",
                    _collapsed(document.read_text(encoding="utf-8")),
                )


if __name__ == "__main__":
    unittest.main()
