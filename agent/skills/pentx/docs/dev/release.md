# Release

## Versioning

- Skill version follows semantic versioning.
- The report and schemas include `schema_version`.
- ADR status changes are recorded; superseded ADRs remain in history.
- Changelog follows Keep a Changelog in `../../CHANGELOG.md`.

## Gates

| Gate | Required | Status (2026-12-24) |
|---|---|---|
| Phase 0 docs | Docs reviewed; links/schemas valid; PR merged into program branch | Done — PR #7 |
| S0 | Safety invariants tested; CI green; baseline performance; program → `main`; tag `pentx-autonomy-s0` | Done — PR #20 (`a1df4e7`) |
| S3 | Tiers/windows/compensation/suspension; program → `main`; tag `pentx-autonomy-s3` | Done — closure PR #39 (`399d35e`), CodeQL PR #41 (`83dae0e`, 818 tests), sync PR #42 (`88cacd0`), promotion PR #40 (`d08bfbd`) |
| S5 | Business impact, dashboard, exec summary, honest docs; program → `main`; tag `pentx-autonomy-s5` | Tasks done — S5-1 through S5-5 merged into `feat/s5-business-ux` via PR #54 (`15c7347`), #55 (`f2bb154`), #56 (`c351543`), #57 (`ba21b61`), and #58 (`eacdaf8`); only remaining `main` promotion gate is S5 security review, controlled demo, promotion, and tag |

Sprints S1 (PR #26) and S2 (PR #27–#32) have no separate `main` gate and shipped
in the S3 milestone. Sprints S4a (AssetGraph, closed via PR #47 at `1816fba`)
and S4b (dynamic cost/planner, closed via PR #52 at `7f0b983`) are complete on
`feat/pentx-autonomy`, have no `main` gate, and are not promoted to `main`.
Sprint 5 tasks are complete: S5-1, S5-2, S5-3, S5-4, and S5-5 are merged into
`feat/s5-business-ux` via PR #54, #55, #56, #57 (`ba21b61`), and #58
(`eacdaf8`). The S5 promotion gate requires security review, a controlled demo,
promotion to `main`, and tag publication.

## S5-5 release checklist (2026-12-24)

Scope: documentation honesty and release readiness for `pentx-autonomy-s5`.
S5-5 is documentation-only; runtime, CLI, and API behavior are unchanged.
S5-1 through S5-5 are merged as recorded above. CI and PR review are recorded;
security review/demo, promotion, and tag items stay unchecked until they
actually complete.

- [x] README/SKILL/status claims audited against implemented behavior.
  - `--swarm` and `--obscura` are documented as unavailable and explicitly
    rejected with exit code 2 (`--swarm is unavailable: the swarm orchestrator
    module is not installed`; `--obscura is unavailable: the obscura wrapper is
    not installed`). Tests: `scripts/tests/test_security_hygiene.py`.
  - Runtime docs state that execution is single-agent and
    single-mission-branch (`branch_id` defaults to `main`); suspension, budgets,
    and circuit breaking are isolation/safety controls, not parallel
    multi-agent or multi-branch orchestration.
  - Phase 4 heuristic JSON outputs (`post-exploit.json`,
    `lateral-movement.json`, `data-exfil.json`, `persistence.json`,
    `token-theft.json`, `credential-dumping.json`) are documented as
    `Suspected` only. `findings_schema.migrate_finding()`,
    `ObservationService`, and report generation normalize/downgrade any
    `Confirmed` finding without a valid replayable artifact to `Suspected`.
- [x] Documentation updated: root `README.md`, skill `README.md`, `SKILL.md`,
  `docs/design/reporting.md`, `docs/plan/status.md`, sprint/status/backlog docs,
  and `CHANGELOG.md`.
- [x] Changelog updated with S5-5 changes and known limitations.
- [x] Migration notes: S5-5 requires no runtime, CLI, or API migration. Across
  S5, new commands (`pentx observe`, `pentx mode`, `pentx notifications`) are
  additive; `--autonomy assisted|full` remain legacy workflow aliases; and
  `--swarm`/`--obscura` are explicitly rejected rather than supported.
- [x] No secrets or target data added to docs/artifacts.
- [x] Local validation on Termux (aarch64, Python 3.14.4, 2026-12-24), run from
  `agent/skills/pentx/scripts`:
  - `.venv/bin/coverage run --source=lib -m unittest discover -s tests -q`:
    1111 tests OK in 209.788 s; core coverage 88.6% (floor 85%); safety-module
    coverage 93.2% (floor 90%).
  - `.venv/bin/ruff check lib tests`: all checks passed.
  - `.venv/bin/mypy lib`: success, no issues in 62 source files.
  - `.venv/bin/bandit -q -r lib -lll -c pyproject.toml`: passed (no high
    severity findings).
  - `.venv/bin/python -m compileall -q lib tests benchmark_graph.py
    benchmark_planner.py` and `node --check observation_ui/app.js`: passed.
  - `.venv/bin/pip-audit -r requirements.txt` and `-r requirements-dev.txt`: no
    known vulnerabilities.
  - `benchmark_planner.py` and `--json --output`: passed; coverage-aware routing
    used 12 actions versus 14 linear, saving 2 redundant actions across three
    scenarios.
  - `benchmark_graph.py` and JSON output: 10,000 nodes / 50,000 edges, seed
    1492, 5 samples, Termux detected, `status=pass`; p95 cold load+plan
    881.8 ms (budget 1,000 ms), p95 warm load+plan 982.2 ms, p95 planner
    decision 1.017 ms (budget 100 ms), p95 gate decision 14.460 ms (budget
    20 ms), peak memory 31.835 MB (budget 512 MB).
  - `pentx.py --list-skill-packs`: listed `core`, `web`, `api`, `cloud`, and
    `infrastructure`.
  - `pentx.py --swarm ...` and `pentx.py --obscura ...`: each exited with code
    2 and the documented unavailable message.
  - Relative Markdown link check on changed docs: 92 links across 14 changed
    Markdown files, 0 missing; claim grep clean; `git diff --check` clean.
- [x] CI green on Python 3.11–3.14 (tests, quality, CodeQL) for PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58): passed after rerun.
  Non-blocking watchpoint: first S5-5 run on Python 3.12 measured p95 cold load+plan 896.457 ms against the 750 ms CI budget and passed on rerun.
- [x] PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) reviewed and merged into `feat/s5-business-ux` (`eacdaf8`).
- [ ] S5 security review and controlled gate demo completed.
- [ ] Programme branch promoted to `main` via PR, tag `pentx-autonomy-s5`
  created and pushed, and release notes published.

## Draft release notes — `pentx-autonomy-s5`

### Highlights

- S5-1: versioned local cost models and deterministic read-only business-impact
  resolution (`Operator-Provided` > `Model-Based-Estimate` > `Not-Quantified`)
  with optional planner weighting and rationale v1.2.
- S5-2: print-ready A4 executive summary plus Markdown mirror with mission
  context, separate statuses/action outcomes, labeled impact ranges, data gaps,
  assumptions, limitations, redaction, and HTML escaping.
- S5-3: read-only `ObservationService`, `pentx observe` CLI, and authenticated
  loopback dashboard with allowlisted reports and explicit heuristic labels.
- S5-4: canonical Co-Pilot/Auto-Pilot modes, hash-bound operator transitions,
  durable notifications, gate/mission/observation/CLI integration, and journaled
  safety downgrades.
- S5-5: documentation honesty and release checklist; no runtime behavior change.

### Known limitations

- One agent and one mission branch at a time (`branch_id` defaults to `main`);
  branch state controls do not provide parallel multi-agent/multi-branch
  orchestration.
- `--swarm` and `--obscura` are unavailable and rejected with exit code 2.
- Phase 4 heuristic JSON outputs remain `Suspected` and do not produce
  replayable confirmation artifacts; any `Confirmed` finding without valid
  replayable evidence is downgraded to `Suspected`.
- Legacy phase/tool wrappers remain outside the core coverage denominator;
  benchmark fixtures are synthetic and do not replace a live authorized
  validation or a manual soak test.
- The CI graph-benchmark margin on Python 3.12 is a watchpoint: the first S5-5
  run measured p95 cold load+plan 896.457 ms against the 750 ms CI budget and
  passed on rerun; monitor future margin (non-blocking follow-up).
- Security review/demo, promotion to `main`, and tag publication are still
  required before publishing this draft as the S5 release.

## Deprecation

- Announce the deprecation in the changelog and CLI warning.
- Keep the old path for one sprint if safe.
- Remove only with a test proving the new path and a documented migration.
- Security bypasses are removed immediately, not deprecated.

## Feature flags

- Risky behavior may be gated by config flags with safe defaults.
- Both paths need tests.
- Flags are removed after validation; they are not permanent API.
- A flag must never disable a safety invariant.

## Rollback

- Revert the merge commit or deploy the previous tag.
- Restore the last valid graph snapshot and replay the journal.
- Never edit the WAL/ledger to hide corruption.
