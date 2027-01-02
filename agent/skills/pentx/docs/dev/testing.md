# Testing

## Principles

- Hermetic: no network, no nmap/nuclei/sqlmap, no real targets.
- Deterministic: fake clock, fake IDs, fake executor, fixed fixtures.
- Safety-first: every invariant has a test that fails closed.
- Fast unit tests; heavier integration/benchmark tests are explicit.

## Test layers

1. **Unit** — parsers, normalization, confidence, cost, budget arithmetic.
2. **Integration** — mission/gate/planner/executor with a fake executor.
3. **Security invariants** — scope, mandate, ledger, evidence, secrets, API auth.
4. **Crash/recovery** — WAL/ledger corruption, snapshot+replay.
5. **Property-based** — CIDR/IPv6/IDN, budget invariants, confidence bounds.
6. **Benchmark** — 10k/50k graph, planner, gate.
7. **Soak** — 4h mission with simulated resistance (nightly/manual).

## Doctrine refactor

Old tests encode the legacy doctrine (advisory scope, non-blocking expiry,
hard-deny override). Do not delete them blindly.

1. Create `test/refactor-doctrine` from `feat/s0-fondations`.
2. Write the new invariant tests first (they should fail against the old code).
3. Implement/fix the behavior.
4. Adapt the old tests to the new doctrine with an ADR reference.
5. Merge the branch before the S0 gate.

## Coverage

- Global line coverage >= 85% on the autonomy core (`lib/`).
- Legacy phase modules stay outside the unit coverage denominator in
  `pyproject.toml`; S0-6 covers their command construction with targeted
  injection tests. D3a defines the accepted harness and coverage contract in
  [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md): at D3a all seven
  excluded modules were in scope, `pentx_common.py` is measured separately, a dedicated
  coverage job with explicit floors precedes progressive reintegration, and
  the core `>= 85%` and safety `>= 90%` floors must not be lowered. D3b delivered
  the hermetic harness and informational baseline in
  [`d3b-coverage-baseline.md`](d3b-coverage-baseline.md) (merged via PR #74
  `239320e`; 1303 tests; six legacy wrappers 84.1%, `pentx_common.py` 80.3%,
  seven-module total 82.7%; `pyproject.toml` unchanged). D3c merged the
  dedicated `coverage-legacy` job and report in
  [`d3c-coverage-report.md`](d3c-coverage-report.md) via PR #75 (`ba699e2`) on
  Python 3.11–3.14 (`>= 70%` aggregate, `>= 60%` per legacy wrapper, `>= 75%`
  separately for `pentx_common.py`). First progressive D3c step merged via PR
  #83 (`0a31a83`): `owscan_wrapper.py` removed from `pyproject.toml` `omit` with
  direct tests. Second step merged via PR #84 (`61b8834`): `tool_manager.py`
  removed from `omit` with its existing direct hermetic tests, core coverage
  87.8% and safety 93.4%. Third step merged via PR #85 (`32f3015`):
  `pentx_common.py` removed from `omit` with existing direct and indirect
  tests, core coverage 87.6% and safety 93.4%. Fourth step merged via PR #86
  (`03f2fd7`): `phase_scan.py` removed from `omit` with existing direct and
  indirect tests (336/379 statements, 88.7%), core coverage 87.6% (36426
  statements, 4527 missed) and safety 93.4% (11388 statements, 746 missed).
  Fifth step merged via PR #87 (`7485490`): `phase_recon.py` removed from
  `omit` with existing direct and indirect tests (306/366 statements, 83.6%),
  core coverage 87.5% (36792 statements, 4585 missed) and safety 93.4% (11388
  statements, 746 missed). Sixth step merged via PR #88 (`f3bdc93`):
  `phase_exploit.py` removed from `omit` with existing direct and indirect tests
  (218/275 statements, 79.3%). Seventh and final step merged via PR #89
  (`5f1df3d`):
  `phase_vuln.py` removed from `omit` with existing direct and indirect tests
  (330/432 statements, 76.4%), core coverage 87.3% (37499 statements, 4746
  missed) and safety 93.4% (11388 statements, 746 missed); no legacy module
  remains excluded. D3c is closed with that final change merged via PR #89
  (`5f1df3d`). D3d
  merged via PR
  #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge) with the opt-in loopback
  lab, short smoke profile, simulated 4-hour soak profile, and manual
  authorized-target runbook in
  [`d3d-validation-runbook.md`](d3d-validation-runbook.md). The four D3b
  defects are fixed by PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80
  (`78c80e8`), and PR #81 (`b865414`); PR #78 (`4ef177e`) adds opt-in
  quasi-real loopback validation (`scripts/quasi_real_validation.py --opt-in`
  or `PENTX_QUASI_REAL_OPT_IN=1`, disabled by default, internal loopback guard,
  redacted JSON report), while `--loopback-only` remains the separate
  `pentx.py` network-isolation mode from PR #77. Automated validation stays
  loopback-only and the soak is never a PR gate; D3b and D3d are closed.
- Safety modules (`approvals`, `execution_policy`, `risk_policy`,
  `action_journal`, `scope_context`, `scope_resolver`, `ephemeral_attestation`,
  `mandate`, `mandate_evolution`, `mandate_wizard`, `risk_budget`,
  `destruction_policy`, `destructive_window`, `baseline_calibration`,
  `detection_score`, `circuit_breaker`, `destructive_gate`, `compensation`,
  `runtime_contracts`, `module_registry`, `module_bindings`) >= 90%.
- Coverage is a floor, not a substitute for invariant tests.
- C1 command runtime tests cover registry closure, validation order,
  authorization, durable lease lifecycle/epochs/expiry, idempotency replay and
  conflict, secret-free audits, invalid results, crash recovery, corrupt logs,
  read-only projections, and the `branch.resume` pilot path.
- C2 registry tests cover strict catalog syntax/limits/secret rejection,
  duplicate/missing/cyclic declarations, topological ordering, exact
  `CommandRegistry` coherence, read-only module/agent projections, and
  observation schema `1.2` module/agent projections (carried in `1.3`).
- C3 binding tests cover immutable `module_id` → `CommandSpec` assignment,
  missing/duplicate/extra/ambiguous/wrong-owner/unknown bindings, collection
  limits and malformed values, secret-free errors, exhaustive validation with
  `ModuleRegistry.commands()`, the `mission-core` → `branch.resume` pilot
  binding, absence of dynamic loading, and read-only observation `schema 1.3`
  `bindings` projection/integrity errors.

C1–C3 were delivered via PR #59–#61 and included in S5, promoted to `main` via
PR #62 (`66a2416`, tag `pentx-autonomy-s5`). C4 (`pentx command`) is merged
into `main` via PR #63 (`44c34cb`); its `test_command_cli.py` suite covers the
operator commands, combined help output for `command` and `observe`, replay
without constructing `MissionController` or mutating mission files, lease
conflicts without touching files, and lazy controller construction after lease
validation. C4 adds no dynamic loading or extra authority. D4 (benchmark
stability and graph snapshot performance) is merged via PR #64 (`1819bca`),
with 20 measured samples / 2 warm-ups by default, CI JSON assertions, and
validation-preserving snapshot fast paths. D6 is merged via PR #65
(`c8c7869`) and adds `scripts/tests/test_docs_consistency.py` to verify
relative links, ADR index and summaries, canonical documents,
runtime/benchmark constants, and the PR template checklist. D1a (runner,
merged via PR #66, `517f34b`) is covered by
`scripts/tests/test_compensation_runner.py` (protocol bounds, allowlist,
secret scanning, timeout/cancel/terminate/reap, typed failures, explicit
in-process opt-in) and `test_compensation_runner_termux_smoke.py` (spawn smoke).
D1b (controller wiring, ADR-0014, merged via PR #67, `9f55d68`) is
covered in `test_compensation.py` by the seven `CompensationRunnerWiringTest`
cases: fail-closed configuration, subprocess `noop` simulation and payload-free
traces, simulation selecting `noop` over a real adapter, allowlisted real
adapter execution plus unlisted rejection, unavailable runner without fallback,
runner error mapping, and pre-cancellation without spawning. Existing
compensation tests continue to cover explicit adapter objects, failure
blocking/suspension, journaling, idempotence, and timeouts. D1b validation
passed 1236 tests on the full suite.

## D2 implementation tests and deferred proposals

D2a (ADR-0015, docs-only) is merged via PR #69 (`7746dad`). D2b-1 is merged via
PR #70 (`3e5eba3`): `test_storage_retention.py`, `test_graph_loader.py`,
`test_graph_events.py`, and `test_graph_compaction.py` cover centralized
config/precedence/sources, ledger integrity and lock safety, snapshot
v2/migration/backup, and graph compaction/checkpoint crash safety. Validation at
merge: 1263 tests OK, 87.8% coverage, `ruff`/`mypy`/`bandit -lll`/`compileall`,
benchmarks, and CI green.

D2b-2 is merged via PR #71 (`4136d0a`, squash of `0e72d13` + `1b400a3`): ops
rotation tests in `test_storage_retention.py` (boundary rotation, partial tail,
cap removal, failed audit, aggregate readers, tampered/missing archives,
read-only ledger), evidence/prune and proposal tests in
`test_evidence_integrity.py`, and CLI tests in `test_storage_cli.py`. Validation
at merge: 1280 tests OK, 87.6% global coverage (93.4% safety), `compileall`,
targeted `pyflakes`, `test_docs_consistency`, and `git diff --check` pass; CI
PR #71 was 7/7 green (quality/mypy, CodeQL, analyze, Python 3.11–3.14);
`benchmark_planner.py` passes, while `benchmark_graph.py` needs a clean-device
rerun (thermal-throttling load+plan p95 failure reproduces on baseline
`3e5eba3`; active ops append was optimized to avoid per-record fsync while
rotation archives and the retention ledger remain fsynced). Local `ruff` was
unavailable and local `mypy` aborted with an internal environment error; CI
quality/mypy passed after the `1b400a3` fixes. D2 is complete and D2c is
deferred. D3a–D3d are merged and closed: D3c reintegrated all seven legacy
modules, including the final `phase_vuln.py` via PR #89 (`5f1df3d`), leaving
`omit = []`. Lots 1–3 are merged via PR #90 (`1ccf40d`), PR #91 (`3775e23`),
and PR #92 (`c349a54`); Option A is merged via PR #93 (`8bc510e`). `main` is at
`8bc510e` (updated 2026-12-30); see
[`../plan/status.md`](../plan/status.md) for the single source of truth. D4 is
merged (PR #64) and is not a proposal; D2c is deferred. D5 is a docs-only lot in
review on `docs/lot-d5-architecture-adrs` (not merged): ADR-0018 is Accepted,
ADR-0019 to ADR-0024 are Proposed, with no runtime code. E1–E4 remain proposals
without implementation commitment. Before any implementation, each accepted ADR
must have fail-closed tests. Required D2 coverage:

- **[D2b-1 and D2b-2 done] StorageRetentionConfig:** exact centralized
  defaults (`8 MiB` segment, `4` archives, `64 MiB` graph threshold, auto-purge
  flags `false`); strict precedence CLI > env > config > default with per-field
  source labels; every supplied layer validated independently; rejection of
  unknown/duplicate keys, wrong types, booleans-as-integers, floats/non-finite
  values, negatives, zero segment size, out-of-range values, malformed/empty
  env values, missing explicit config paths, and `true` auto-purge flags;
  failed resolution performs no mutation. `pentx storage status` is read-only,
  reports values/sources, and fails non-zero on invalid config.
- **[D2b-1 and D2b-2 done] No hard-coded thresholds:** ops rotation and graph
  compaction tests use tiny configured values to prove behavior follows
  configuration; retention literals are confined to the centralized
  defaults/validation module.
- **[D2b-2 done] Ops rotation and readers:** record-boundary rotation, checksummed
  archives, archive cap removes only oldest ops archive with retention audit,
  aggregate counts/latest decisions preserved across segments, failed audit
  write blocks removal, trace header preserved when its archive is removed.
- **[D2b-1 done] Snapshot and migration:** v2 schema version independent from
  graph schema; v1 read does not auto-migrate; explicit migration with
  `.v1.bak` backup and atomic `0600` output; corruption/mismatch leaves source
  untouched; corrupt v2 falls back only when replay integrity is provable.
- **[D2b-1 done] Graph compaction/checkpoints:** threshold and explicit modes,
  `0` disables auto only, snapshot+checkpoint/tail equals full replay, no
  archive deletion by compaction, crash injection at ordering boundaries,
  single-writer rejection, missing/mismatched archive/checkpoint fail closed.
- **[D2b-2 done] Evidence/prune and audit:** deterministic inventory, SHA-256
  verification, orphan deletion audited intent/result, referenced evidence
  included only with explicit request and downgraded to `Suspected`, failed
  audit write prevents deletion, evidence auto-purge impossible, expired
  unconsumed proposals removed while consumed/future proposals remain.
- **[D2b-2 done] CLI:** `pentx storage status|compact|prune` read-only status,
  source labels, non-zero invalid-config exit, `--confirm` required for mutation,
  deterministic JSON, no secrets, and no mutation on failure.

## D3 legacy wrapper harness (D3a–D3d merged; D3b/D3d closed, D3c closed)

The full audit, accepted direction, and coverage floors are in
[`legacy-wrapper-harness.md`](legacy-wrapper-harness.md). D3a is merged via
PR #73 (`ad35433`) and D3b via PR #74 (`239320e`). D3b harness files are
`tests/_hermetic_harness.py`, `tests/test_hermetic_phases.py`,
`tests/test_hermetic_wrappers.py`, and `tests/test_hermetic_common.py`; the
informational baseline is in
[`d3b-coverage-baseline.md`](d3b-coverage-baseline.md). The required D3
sequence is:

- **D3a (done, PR #73):** inventory the seven modules currently omitted by
  `pyproject.toml` (`phase_recon.py`, `phase_scan.py`, `phase_vuln.py`,
  `phase_exploit.py`, `owscan_wrapper.py`, `tool_manager.py`,
  `pentx_common.py`), document existing tests and safety gaps, and fix the
  harness, seam, coverage, and validation boundaries.
- **D3b (done and closed, PR #74):** hermetic default harness with temporary
  fake binaries, loopback-only HTTP fixtures, real `RunContext`/gate/scope
  decisions, parser/error/timeout coverage, and a separate `pentx_common.py`
  measurement; records the per-module coverage baseline without changing the
  main denominator. Automated live validation is loopback lab only. The four
  pre-existing defects are fixed by PR #77 (`4a93593`), PR #79 (`3a41b15`),
  PR #80 (`78c80e8`), and PR #81 (`b865414`), each with regression tests.
- **D3c (dedicated job/report done, PR #75 `ba699e2`; `owscan_wrapper.py`
  merged via PR #83 `0a31a83`; `tool_manager.py` merged via PR #84 `61b8834`;
  `pentx_common.py` merged via PR #85 `32f3015`; `phase_scan.py` merged via
  PR #86 `03f2fd7`; `phase_recon.py` merged via PR #87 `7485490`;
`phase_exploit.py` merged via PR #88 `f3bdc93`; final `phase_vuln.py` merged
via PR #89 `5f1df3d`):** the
  dedicated coverage job enforces explicit floors (`>= 70%` aggregate and
  `>= 60%` per module for the six legacy wrappers; `>= 75%` separately for
  `pentx_common.py`) on Python 3.11–3.14. `scripts/tests/test_owscan_wrapper.py`
  adds direct contracts and `owscan_wrapper.py` is removed from
  `pyproject.toml` `omit` (91/91 statements, 100.0%). `tool_manager.py` is
  removed from `omit` with its existing direct `ToolManagerHermeticTests` and
  measures 126/131 statements (96.2%); core coverage is 87.8% and safety 93.4%.
  `pentx_common.py` is removed from `omit` with existing direct and indirect
  tests and measures 807/998 statements (80.9%). `phase_scan.py` is removed
  from `omit` with existing direct and indirect tests and measures 336/379
  statements (88.7%); core coverage was 87.6% (36426 statements, 4527 missed)
  and safety 93.4% (11388 statements, 746 missed). `phase_recon.py` was merged
  via PR #87 (`7485490`), removed from `omit` with existing direct and indirect
  tests, and measures 306/366 statements (83.6%). `phase_exploit.py` was merged
  via PR #88 (`f3bdc93`), removed from `omit` with existing direct and indirect
  tests, and measures 218/275 statements (79.3%). `phase_vuln.py` is removed
  from `omit` via PR #89 (`5f1df3d`) with existing direct and indirect tests and
  measures 330/432 statements (76.4%); core coverage is 87.3% (37499
  statements, 4746 missed) and safety 93.4% (11388 statements, 746 missed).
  No legacy module remains excluded; `omit` is empty. Core coverage `>= 85%`
  and safety coverage `>= 90%` must never be lowered. See
  [`d3c-coverage-report.md`](d3c-coverage-report.md).
- **D3d (done and closed, PR #76 `3414ded`):**
  `scripts/d3d_validation.py` adds the disabled-by-default opt-in loopback lab
  runner with a 2-second smoke profile and a 4-hour soak profile (manual or
  nightly only, never a PR gate), a loopback-only HTTP fixture server and
  network guard, real signed-mandate/safe-mode gate and scope contexts,
  cyclic `403`/`429`/`503`/rate-limit/reset resistance with bounded retries and
  `Retry-After` capping, resource-timeout/workspace/memory bounds, periodic
  atomic checkpoint reports, redaction, cleanup/leak checks, and explicit
  artifact retention. `scripts/tests/test_d3d_validation.py` covers all
  automated paths (17 tests), including a fake-clock full 4-hour soak, and
  `.github/workflows/d3d-soak.yml` is schedule/`workflow_dispatch` only.
  [`d3d-validation-runbook.md`](d3d-validation-runbook.md) documents smoke,
  soak, cleanup, reports, and the manual live-target procedure requiring
  explicit written authorization and a signed mandate. Real targets never run in
  CI.
- **D3b/D3d follow-ups (done, PR #77–#81):** PR #77 adds opt-in `--offline` /
  `--loopback-only` network isolation in `pentx.py`, fixes raw HTTP status/body
  handling, and honors `--skip-nuclei`; PR #79 applies gate checks before using
  a cached runtime profile; PR #80 parses the nmap XML `portid` attribute;
  PR #81 guards `BeautifulSoup` with CSRF protection. PR #78 adds
  `scripts/quasi_real_validation.py` (`--opt-in` or
  `PENTX_QUASI_REAL_OPT_IN=1`, `--report`, internal loopback guard, redacted
  JSON report; disabled by default). It does not accept `--loopback-only`,
  which is the distinct `pentx.py` network-isolation mode from PR #77.
  D3b and D3d are closed.

**Deferred tests tied to D5 ADRs (proposals only; D5 is docs-only and adds no
runtime tests; D4 is merged via PR #64):**

- E2a / [ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md)
  (Proposed, priority GO): `scope.propose` requires evidence/justification;
  auto-inclusion only for targets in the initial signed mandate; asynchronous
  operator approval for any expansion; denylist/forbidden-zone override rejected
  fail-closed; immutable versions, CAS, stale/ambiguous/concurrent transitions
  rejected; gate p95 < 20 ms and no proposal call on the normal hot path.
- E2b / [ADR-0020](../adr/0020-mandatory-traffic-proxy-and-replayable-evidence.md)
  (Proposed, conditional GO after E2a): active traffic traverses the proxy for
  scope/rate enforcement, bypass/fallback/proxy unavailable/missing policy/
  unverifiable proof fails closed, plain Termux lacks E2b; durable ordered
  replayable evidence without secrets/payloads, offline `ObservationService`
  verification, write failure blocks; dedicated budget p95 < 50 ms CI / < 150 ms
  Termux (20 samples after 2 warm-ups, proxy minus direct baseline), ADR-0012
  unchanged, no TLS interception.
- E3a / [ADR-0021](../adr/0021-sandboxed-shell-kali-execution-contract.md)
  (Proposed, conditional GO under container runtime/security review): ephemeral
  per-action container, read-only root, bounded workspace/tmpfs and explicit
  CPU/memory/pids/time/FS/output/network limits, digest-pinned image, no host
  secret/path/runtime socket; stale/mismatched `BranchLease`/`ActorRef`/
  `request_id` rejected before execution; cleanup/orphan recovery; unavailable
  isolation has no host fallback. ADR-0014 is not an OS sandbox.
- E3b / [ADR-0022](../adr/0022-two-stage-dynamic-tools-skills-mcp-promotion.md)
  (Proposed, conditional GO after E3a/E2b): `tool.propose` sandbox-only; frozen
  hash, static/supply-chain (AGPL/dependency) checks, sandbox validation,
  operator approval bound to hashes; declarative `ModuleRegistry` promotion to
  reviewed handlers/sandbox contract without dynamic import/plugin; untrusted
  MCP no auto-launch; failed/rejected/revoked stays unrunnable.
- E1 / [ADR-0023](../adr/0023-persistent-event-driven-planner.md) (Proposed,
  study/ADR GO; implementation after D5 in a separate lot): schema-versioned,
  hash-bound durable event-sourced planner; deterministic offline replay without
  network/tools/mutations; intent durable before dispatch; duplicate
  reconciliation, single writer via lease/epoch, stale writes rejected;
  corrupted/inconsistent state fails closed without fallback (ADR-0015
  retention); planner p95 < 100 ms, graph budgets unchanged.
- E4 / [ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md) (Proposed,
  deferred after E1): depth ≤ 2, fan-out ≤ 4, nodes ≤ 21, active workers ≤ 4,
  lease TTL 30 s default/300 s max, work-item timeout 60 s default/300 s max;
  atomic budget subdivision ≤ parent; every action re-gated; stale/mismatched
  results rejected; stop/kill/reap cascade and orphan recovery; no swarm.

## Lot 3 evidence schema, mode propagation, and audit journal

Reference: [ADR-0017](../adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md).

- `test_findings_schema.py`: v3 mode requirements on findings/artifacts, legacy
  v2 without mode remains valid and `Confirmed`, v1 migration, future schema
  versions fail closed, migration/merge reject mode conflicts, strongest signal
  wins, and artifact chain fields are forbidden.
- `test_engagement_mode_propagation.py`: mode normalization/encoding, no
  invented modes, explicit conflict rejection, store and directory merge
  behavior without source rewrites, and context-to-finding/artifact propagation
  through `RunContext`, `ActionExecutor`, technique actions, and PoC recapture.
- `test_common_store.py`: new writes use v3 with mode, legacy additions without
  mode stay v2 `Confirmed`, future archives fail closed, and dedup/merge keep
  strongest fields.
- `test_audit_journal.py` (`AuditJournalCoreTests`,
  `EvidenceAuditStoreIntegrationTests`, `EvidenceAuditPruneIntegrationTests`):
  canonical chain/aliases, tamper/delete/reorder/truncate detection, private
  permissions, concurrent thread/process appends, secret/raw-field rejection,
  read-only operations not creating journals, metadata-only events,
  corruption/write failure blocking store writes and pruning, and prune
  intent/result records.
- `test_docs_consistency.py`: asserts runtime schema/mode/journal constants and
  ADR-0017/index/summary references match the documentation, including the
  absence of stale schema-v2/optional-mode claims.
- `test_docs_consistency.py` (D5 docs-only guard): asserts ADR-0018–0024 and
  their French summaries exist, are linked from `docs/adr/README.md` and
  `docs/plan/README.md`, have the required sections, ADR-0018 is `Accepted`,
  ADR-0019–0024 are `Proposed`, the ADR-0018 matrix covers E2a/E2b/E3a/E3b/E1/E4
  and R-22–R-28, D2c is deferred, ADR-0012 budgets are unchanged, and plaintext
  references to `main` use `8bc510e`.

## Required security tests

- Out-of-scope target denied; CNAME/CDN/IPv6/IDN cases.
- Expired/replayed/tampered approval denied.
- Tier 3 without two signals denied; with two signals labeled.
- Unauthenticated API mutation rejected.
- Finding without evidence cannot be `Confirmed`.
- Known secret patterns absent from reports.
- HTML injection escaped.
- Corrupted WAL/ledger stops execution.
- Degraded mode preserves all safety checks.

## Fixtures

- Use small synthetic graphs and HTTP exchanges.
- Do not commit real credentials, cookies, or target data.
- Use `.jsonl.example`/`.json` examples for docs and tests.
- Keep fixture sizes small; generate large graphs in code.

## Running

From `agent/skills/pentx/scripts`:

```bash
python3 -m pip install --require-hashes -r requirements.lock
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -q
python3 benchmark_planner.py
python3 benchmark_graph.py
python3 benchmark_graph.py --json-output /tmp/pentx-graph-benchmark.json
python3 pentx.py --list-skill-packs
```

`benchmark_graph.py` generates deterministic 10k/50k synthetic snapshots,
clears caches for cold load measurements, exercises warm load+plan, planner
decisions, and the no-network gate, records p95/memory, and fails when the
ADR-0012 `PerformanceBudget` is exceeded. It runs 20 measured samples after 2
unmeasured warm-ups by default; `--json-output PATH` writes the JSON report
while the Markdown summary stays on stdout. Budgets can be reviewed or overridden
with `PENTX_GRAPH_LOAD_PLAN_BUDGET_MS`, `PENTX_PLANNER_DECISION_BUDGET_MS`,
`PENTX_GATE_DECISION_BUDGET_MS`, and `PENTX_GRAPH_MAX_MEMORY_MB`; the benchmark
uses the 750 ms CI budget by default and 1,000 ms when Termux is detected.

CI runs the same checks on Python 3.11–3.14, including both benchmark scripts
and JSON output validation, plus Ruff, mypy, Bandit, pip-audit, coverage, and
CodeQL.
