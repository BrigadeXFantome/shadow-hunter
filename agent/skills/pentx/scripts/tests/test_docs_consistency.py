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


if __name__ == "__main__":
    unittest.main()
