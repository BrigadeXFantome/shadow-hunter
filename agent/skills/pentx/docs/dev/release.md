# Release

## Versioning

- Skill version follows semantic versioning.
- The report and schemas include `schema_version`.
- ADR status changes are recorded; superseded ADRs remain in history.
- Changelog follows Keep a Changelog in `../../CHANGELOG.md`.

## Gates

| Gate | Required | Status (2026-12-25) |
|---|---|---|
| Phase 0 docs | Docs reviewed; links/schemas valid; PR merged into program branch | Done — PR #7 |
| S0 | Safety invariants tested; CI green; baseline performance; program → `main`; tag `pentx-autonomy-s0` | Done — PR #20 (`a1df4e7`) |
| S3 | Tiers/windows/compensation/suspension; program → `main`; tag `pentx-autonomy-s3` | Done — closure PR #39 (`399d35e`), CodeQL PR #41 (`83dae0e`, 818 tests), sync PR #42 (`88cacd0`), promotion PR #40 (`d08bfbd`) |
| S5 | Business impact, dashboard, exec summary, honest docs, C1–C3 runtime foundations; `feat/s5-business-ux` → `feat/pentx-autonomy` → `main`; tag `pentx-autonomy-s5` | Tasks and C1–C3 done — merged into `feat/s5-business-ux` via PR #54 (`15c7347`), #55 (`f2bb154`), #56 (`c351543`), #57 (`ba21b61`), #58 (`eacdaf8`), #59 (`206ee69`), #60 (`ca83cc1`), and #61 (`63fd5af`); remaining: S5 security review, controlled demo, promotion through `feat/pentx-autonomy`, and tag. No `pentx command` CLI is included. |

Sprints S1 (PR #26) and S2 (PR #27–#32) have no separate `main` gate and shipped
in the S3 milestone. Sprints S4a (AssetGraph, closed via PR #47 at `1816fba`)
and S4b (dynamic cost/planner, closed via PR #52 at `7f0b983`) are complete on
`feat/pentx-autonomy`, have no `main` gate, and are not promoted to `main`.
Sprint 5 tasks and the C1–C3 runtime lots are complete on `feat/s5-business-ux`:
S5-1 through S5-5 via PR #54–#58, and C1 through C3 via PR #59–#61. The S5 gate
includes C1–C3, does not expose a `pentx command` CLI, and requires security
review, a controlled demo, promotion to `main`, and tag publication.

## S5 promotion path (2026-12-25)

The only remaining program-to-`main` gate is S5, including C1–C3:

1. Review `feat/s5-business-ux` (base `222f57f`, PR #54–#61 plus this
   documentation alignment) and complete the S5 security review and controlled
   demo. Confirm that no `pentx command` CLI is announced or required.
2. Merge `feat/s5-business-ux` into `feat/pentx-autonomy` via a reviewed PR.
   The program branch then carries S5, C1–C3, and the prior S4a/S4b work.
3. Promote `feat/pentx-autonomy` to `main` via the S5 gate PR, create and push
   tag `pentx-autonomy-s5`, and publish the release notes below.

C4 (`pentx command`) is frozen in place on `feat/c4-command-cli` and is excluded
from this path. Resume it only after the S5 gate, after fixing the `pentx.py`
help regression and the premature `MissionController` instantiation at
`command_cli.py:454`.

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
- [ ] S5 security review and controlled gate demo completed (including C1–C3).
- [ ] `feat/s5-business-ux` merged into `feat/pentx-autonomy` via reviewed PR.
- [ ] Programme branch promoted to `main` via PR, tag `pentx-autonomy-s5`
  created and pushed, and release notes published.

## S5 gate scope update — C1–C3 (2026-12-25)

C1 (`206ee69`, PR #59), C2 (`ca83cc1`, PR #60), and C3 (`63fd5af`, PR #61) are
merged into `feat/s5-business-ux` and are part of the S5 gate. They add internal
runtime contracts, a closed command service, an immutable module registry, and
immutable module-to-command bindings; they do not expose `pentx command`, load
code dynamically, or grant authority. Recorded validation at C3: 1186 tests,
88.5% core coverage, 93.6% safety-module coverage (`module_bindings.py` 100%),
CI green on Python 3.11–3.14, quality, CodeQL, and analyze.

C4 (`pentx command`) is frozen in place on `feat/c4-command-cli` (uncommitted
WIP, not merged, not part of `pentx-autonomy-s5`). After the S5 gate it must be
resumed with fixes for the `pentx.py` help regression and the premature
`MissionController` instantiation at `command_cli.py:454`.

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
- C1–C3 runtime foundations (internal only): shared immutable runtime contracts
  (ADR-0013), closed `CommandService` with durable single-writer leases,
  idempotency, and hash-chained audit, immutable `ModuleRegistry`, and immutable
  `ModuleBindingRegistry` (`mission-core` → `branch.resume`), with read-only
  observation projections (`1.1`–`1.3`). C1–C3 grant no dynamic loading or
  authority, and this release does not expose a `pentx command` CLI.

### Known limitations

- One agent and one mission branch at a time (`branch_id` defaults to `main`);
  branch state controls do not provide parallel multi-agent/multi-branch
  orchestration.
- `--swarm` and `--obscura` are unavailable and rejected with exit code 2.
- C4 (`pentx command`) is frozen on `feat/c4-command-cli` and is not part of
  this release; there is no `pentx command` CLI. Post-C4 proposals D1–D6 and
  E1–E4 are proposals only, not committed functionality.
- Phase 4 heuristic JSON outputs remain `Suspected` and do not produce
  replayable confirmation artifacts; any `Confirmed` finding without valid
  replayable evidence is downgraded to `Suspected`.
- Legacy phase/tool wrappers remain outside the core coverage denominator;
  benchmark fixtures are synthetic and do not replace a live authorized
  validation or a manual soak test.
- The CI graph-benchmark margin on Python 3.12 is a watchpoint: the first S5-5
  run measured p95 cold load+plan 896.457 ms against the 750 ms CI budget and
  passed on rerun; monitor future margin (non-blocking follow-up; candidate D4).
- Security review/demo, promotion through `feat/pentx-autonomy` to `main`, and
  tag publication are still required before publishing this draft as the S5
  release.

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
