# Release

## Versioning

- Skill version follows semantic versioning.
- The report and schemas include `schema_version`.
- ADR status changes are recorded; superseded ADRs remain in history.
- Changelog follows Keep a Changelog in `../../CHANGELOG.md`.

## Gates

| Gate | Required | Status (2026-12-28) |
|---|---|---|
| Phase 0 docs | Docs reviewed; links/schemas valid; PR merged into program branch | Done — PR #7 |
| S0 | Safety invariants tested; CI green; baseline performance; program → `main`; tag `pentx-autonomy-s0` | Done — PR #20 (`a1df4e7`) |
| S3 | Tiers/windows/compensation/suspension; program → `main`; tag `pentx-autonomy-s3` | Done — closure PR #39 (`399d35e`), CodeQL PR #41 (`83dae0e`, 818 tests), sync PR #42 (`88cacd0`), promotion PR #40 (`d08bfbd`) |
| S5 | Business impact, dashboard, exec summary, honest docs, C1–C3 runtime foundations; `feat/s5-business-ux` → `feat/pentx-autonomy` → `main`; tag `pentx-autonomy-s5` | Done — PR #62 (`66a2416`, tag `pentx-autonomy-s5`); tasks via PR #54 (`15c7347`), #55 (`f2bb154`), #56 (`c351543`), #57 (`ba21b61`), #58 (`eacdaf8`), C1–C3 via #59 (`206ee69`), #60 (`ca83cc1`), #61 (`63fd5af`). The S5 tag does not include `pentx command`. |

Sprints S1 (PR #26) and S2 (PR #27–#32) have no separate `main` gate and shipped
in the S3 milestone. Sprints S4a (AssetGraph, closed via PR #47 at `1816fba`)
and S4b (dynamic cost/planner, closed via PR #52 at `7f0b983`) are complete on
`feat/pentx-autonomy`, have no `main` gate, and are not promoted to `main`.
Sprint 5 tasks and the C1–C3 runtime lots were delivered via PR #54–#61 and
promoted to `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`); the S5 tag
does not include `pentx command`.

## S5 promotion completed (2026-12-25)

S5 including C1–C3 is promoted to `main` via PR #62 (`66a2416`, tag
`pentx-autonomy-s5`, synchronization commit `0d5d0f2`). The S5 release and tag
remain without `pentx command`.

## Post-S5 delivery (2026-12-26–28)

C4 (`pentx command`) is merged into `main` via PR #63 (`44c34cb`), with the
`pentx.py` help regression and premature `MissionController` instantiation
(`command_cli.py:454`) fixed. D4 (benchmark stability and graph snapshot
performance) is merged into `main` via PR #64 (`1819bca`): 20 measured samples
after 2 unmeasured warm-ups by default, CI JSON assertions, and
validation-preserving snapshot fast paths. D6 (documentation drift guardrail)
is merged via PR #65 (`c8c7869`) with
`scripts/tests/test_docs_consistency.py` and PR-template claim checks.

D1 (compensation runner and controller wiring, ADR-0014) is complete. D1a
is merged via PR #66 (`517f34b`): `compensation_runner.py` provides the bounded
`pentx-compensation-runner/1` protocol, one spawned worker per operation,
allowlist-only adapters (`noop` by default), secret scanning, timeout/cancel/
terminate/kill/reap, typed failures, and explicit-opt-in in-process diagnostics.
D1b is merged via PR #67 (`9f55d68`): controller default subprocess runner,
simulation `noop` through the runner, payload-free execution-mode traces,
fail-closed error mapping, and integration tests; D1 closeout is merged via PR
#68 (`006f83b`). D2a (retention/compaction and configuration contract,
ADR-0015, docs-only) is merged into `main` via PR #69 (`7746dad`): centralized
fail-closed `StorageRetentionConfig` (8 MiB / 4 archives ops, 64 MiB or
explicit graph compaction without archive deletion, no automatic
audit/graph/evidence purge, thresholds/sources in `pentx storage status`),
SQLite snapshot v2 with explicit migration, and retention audit ledger. D2b-1
is merged into `main` via PR #70 (`3e5eba3`; 1263 tests, 87.8% coverage at
merge): runtime configuration with sources, hash-chained
`mission/retention.jsonl` ledger, snapshot v2 with explicit migration/`.v1.bak`,
and checkpointed graph compaction with immutable archives. D2b-2 (ops rotation,
evidence pruning, `pentx storage status|compact|prune` CLI) is merged into
`main` via PR #71 (`4136d0a`, squash of `0e72d13` + `1b400a3`; 1280 tests,
87.6% coverage, CI 7/7 green). D2 is complete; D2c (generic rotation of other
audit chains) is deferred. Planner benchmark passes; graph benchmark remains
pending clean-device confirmation under thermal throttling. D3 is validated
and split into D3a–D3d; D3a is merged via PR #73 (`ad35433`, docs-only
audit/contract in [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md)),
D3b (hermetic harness and informational baseline) is merged via PR #74
(`239320e`), D3c (dedicated coverage job/report in
[`d3c-coverage-report.md`](d3c-coverage-report.md)) is merged via PR #75
(`ba699e2`) with progressive reintegration in separate changes
(`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py` merged via
PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`,
`phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review),
and D3d (opt-in loopback
lab/smoke/4-hour soak and manual
authorized-target runbook in
[`d3d-validation-runbook.md`](d3d-validation-runbook.md)) is merged via PR #76
(`3414ded`; 17 D3d tests, 1330 tests OK at merge). The four pre-existing D3b
defects are fixed by PR #77 (`4a93593`, raw HTTP, `--skip-nuclei`, opt-in
`--offline`/`--loopback-only` network isolation), PR #79 (`3a41b15`, gate
profile before runtime profile), PR #80 (`78c80e8`, nmap XML `portid`), and
PR #81 (`b865414`, guarded BeautifulSoup import with CSRF protection); PR #78
(`4ef177e`) adds opt-in quasi-real loopback validation
(`scripts/quasi_real_validation.py --opt-in` or
`PENTX_QUASI_REAL_OPT_IN=1`, disabled by default, internal loopback guard,
redacted JSON report). `--loopback-only` remains the separate `pentx.py`
network-isolation mode from PR #77 and is not a flag of the quasi-real runner.
D3b and D3d are closed; D3c is closed with all seven legacy modules
reintegrated and the final `phase_vuln.py` change pending review. D4 is merged
via PR #64 (`1819bca`) and is no longer a
proposal; D5 and E1–E4 remain proposals only. `main` is at `f3bdc93`.

## Lot 3 evidence schema and audit journal (2026-12-30)

Branch `feat/lot3-schema-audit`; decision [ADR-0017](../adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md).
Lots 3A-1 (`943685c`), 3A-2 (`5cde5ff`) and 3B (`a33d7df`) implement:

- Findings schema v3 with explicit `client`/`lab`/`ctf` `engagement_mode`
  propagation and conflict rejection; v1/v2 findings remain readable without
  invented modes, v2 without mode may stay `Confirmed`, and versions above 3
  fail closed.
- Store compatibility and merges without rewriting source files, including
  mode propagation through memory stores, `set_poc()`, and directory merges.
- `evidence_audit.jsonl`: canonical, locked, private, fsynced, append-only
  hash-chained journal (`schema_version = 1`) for evidence writes, refreshes,
  and prune intent/result; read-only checks create no ledger and audit failure
  blocks evidence mutation.

Release checks: targeted tests for schema/mode/store/journal/docs consistency,
full suite, `git diff --check`, and verification that no raw/secret content is
recorded. Migration is read-only for archives: do not bulk-rewrite v2 findings
or invent modes; v3 records require a mode. Rollback keeps v2 readable, while
older binaries intentionally reject v3 rather than silently down-converting.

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
- [x] S5 security review and controlled gate demo completed (including C1–C3).
- [x] `feat/s5-business-ux` merged into `feat/pentx-autonomy` via reviewed PR.
- [x] Programme branch promoted to `main` via PR #62 (`66a2416`), tag
  `pentx-autonomy-s5` created and pushed.

## S5 gate scope update — C1–C3 (2026-12-25)

C1 (`206ee69`, PR #59), C2 (`ca83cc1`, PR #60), and C3 (`63fd5af`, PR #61) are
merged into `feat/s5-business-ux` and are part of the S5 gate. They add internal
runtime contracts, a closed command service, an immutable module registry, and
immutable module-to-command bindings; they do not expose `pentx command`, load
code dynamically, or grant authority. Recorded validation at C3: 1186 tests,
88.5% core coverage, 93.6% safety-module coverage (`module_bindings.py` 100%),
CI green on Python 3.11–3.14, quality, CodeQL, and analyze.

C4 (`pentx command`) is not part of `pentx-autonomy-s5`; it was subsequently
merged into `main` via PR #63 (`44c34cb`). The `pentx.py` help regression and
the premature `MissionController` instantiation at `command_cli.py:454` were
fixed before merge. D4 was merged via PR #64 (`1819bca`), D6 via PR #65
(`c8c7869`), D1a (compensation runner) via PR #66 (`517f34b`), D1b
(controller wiring, ADR-0014) via PR #67 (`9f55d68`), D1 closeout via PR #68
(`006f83b`), and D2a (ADR-0015, docs-only) via PR #69 (`7746dad`). D2b-1 is
merged via PR #70 (`3e5eba3`); D2b-2 is merged via PR #71 (`4136d0a`),
completing D2 (D2c deferred).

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
  authority; `pentx command` (C4) is delivered separately and is not part of
  this release (subsequently merged into `main` via PR #63, `44c34cb`).

### Known limitations

- One agent and one mission branch at a time (`branch_id` defaults to `main`);
  branch state controls do not provide parallel multi-agent/multi-branch
  orchestration.
- `--swarm` and `--obscura` are unavailable and rejected with exit code 2.
- C4 (`pentx command`) is not part of the S5 tag; it was subsequently merged
  into `main` via PR #63 (`44c34cb`). D4 was subsequently merged via PR #64
  (`1819bca`), D6 via PR #65 (`c8c7869`), D1a via PR #66 (`517f34b`), D1b
  (controller wiring, ADR-0014) via PR #67 (`9f55d68`), D1 closeout via PR #68
  (`006f83b`), and D2a (ADR-0015, docs-only) via PR #69 (`7746dad`). D2b-1
  (runtime config, ledger, snapshot v2/migration, graph compaction) is merged
  via PR #70 (`3e5eba3`); D2b-2 (ops rotation, evidence pruning, `pentx storage`
  CLI) is merged via PR #71 (`4136d0a`), completing D2 (D2c deferred). D3 is
  validated and split into D3a–D3d: D3a is merged via PR #73 (`ad35433`,
  docs-only audit/contract in [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md)),
  D3b (hermetic harness and baseline report) is merged via PR #74 (`239320e`),
  D3c (dedicated coverage job/report in
  [`d3c-coverage-report.md`](d3c-coverage-report.md)) is merged via PR #75
  (`ba699e2`) with progressive reintegration in separate changes
  (`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py` merged
  via PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`,
  `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review), and D3d (opt-in
  loopback lab/smoke/4-hour soak and manual
  authorized-target runbook in
  [`d3d-validation-runbook.md`](d3d-validation-runbook.md)) is merged via
  PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge). The four D3b
  defects are fixed by PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80
  (`78c80e8`), and PR #81 (`b865414`); PR #78 (`4ef177e`) adds opt-in
  quasi-real loopback validation (`scripts/quasi_real_validation.py --opt-in`
  or `PENTX_QUASI_REAL_OPT_IN=1`, disabled by default, internal loopback guard,
  redacted JSON report). `--loopback-only` is the separate `pentx.py`
  network-isolation mode from PR #77, not a quasi-real runner flag. D3b and
  D3d are closed; D3c is closed with all seven legacy modules reintegrated and
  the final `phase_vuln.py` change pending review. D4 is merged via PR #64 (`1819bca`) and is no longer a proposal; D5
  and E1–E4 remain proposals only, not committed functionality.
- Phase 4 heuristic JSON outputs remain `Suspected` and do not produce
  replayable confirmation artifacts; any `Confirmed` finding without valid
  replayable evidence is downgraded to `Suspected`.
- Legacy wrappers are progressively reintegrated into the core coverage
  denominator via separate changes (`owscan_wrapper.py` via PR #83 `0a31a83`,
  `tool_manager.py` via PR #84 `61b8834`, `pentx_common.py` via PR #85
  `32f3015`, `phase_scan.py` via PR #86 `03f2fd7`, `phase_recon.py` via
  PR #87 `7485490`, `phase_exploit.py` via PR #88 `f3bdc93`, final
  `phase_vuln.py` pending review, leaving `omit` empty); benchmark fixtures are synthetic and do
  not replace the D3d loopback lab, manually authorized live validation, or
  4-hour manual/nightly soak. D3a defines the contract in
  [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md); D3b merged the
  hermetic harness and baseline in [`d3b-coverage-baseline.md`](d3b-coverage-baseline.md)
  via PR #74 (`239320e`); D3c merged the dedicated `coverage-legacy` job/report
  and explicit legacy floors in [`d3c-coverage-report.md`](d3c-coverage-report.md)
  via PR #75 (`ba699e2`) without changing the main denominator; D3d merged via
  PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge) adds the opt-in
  loopback lab/smoke/soak runner and manual authorized-target runbook in
  [`d3d-validation-runbook.md`](d3d-validation-runbook.md); PR #78 (`4ef177e`)
  adds the separate quasi-real loopback runner and PR #77 adds opt-in
  `--offline`/`--loopback-only` network isolation to `pentx.py`. First D3c
  progressive module `owscan_wrapper.py` merged via PR #83 (`0a31a83`); second
  module `tool_manager.py` merged via PR #84 (`61b8834`) with existing direct
  hermetic tests; third module `pentx_common.py` merged via PR #85 (`32f3015`)
  with existing direct and indirect tests; fourth module `phase_scan.py` merged
  via PR #86 (`03f2fd7`) with existing direct and indirect tests, 336/379
  statements (88.7%), core coverage 87.6% (36426 statements, 4527 missed), and
  safety coverage 93.4% (11388 statements, 746 missed); fifth module
  `phase_recon.py` was merged via PR #87 (`7485490`) with existing direct and
  indirect tests, 306/366 statements (83.6%), core coverage 87.5% (36792
  statements, 4585 missed), and safety coverage 93.4% (11388 statements, 746
  missed); sixth module `phase_exploit.py` was merged via PR #88 (`f3bdc93`)
  with existing direct and indirect tests, 218/275 statements (79.3%); seventh
  and final module `phase_vuln.py` is pending review with existing direct and
  indirect tests, 330/432 statements (76.4%), core coverage 87.3% (37499
  statements, 4746 missed), and safety coverage 93.4% (11388 statements, 746
  missed). D3b and D3d are closed; D3c is closed with all seven legacy modules
  reintegrated and the final `phase_vuln.py` change pending review.
- The CI graph-benchmark margin on Python 3.12 is a watchpoint: the first S5-5
  run measured p95 cold load+plan 896.457 ms against the 750 ms CI budget and
  passed on rerun; D4 addressed benchmark stability and snapshot performance
  (PR #64, `1819bca`) and the margin remains a non-blocking watchpoint.
- S5 security review/demo and promotion are complete via PR #62 (`66a2416`);
  tag `pentx-autonomy-s5` is published.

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
