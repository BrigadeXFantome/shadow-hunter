# Changelog

All notable changes to the Pentx skill are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic versioning.

## [Unreleased]

### Added

- Hash-pinned runtime installation (2027-01-02): `./install.sh` installs
  `scripts/requirements.lock` with `pip --require-hashes`, validates exact pins,
  hashes, and `requirements.txt` constraints before creating the environment,
  verifies installed versions against the lock in `--check`, and fails closed
  when the lockfile is missing, malformed, or incompatible with the current
  platform/Python. Runtime CI jobs (Python 3.11–3.14 matrix and container
  workflow) install from the lockfile, with a lightweight lock consistency test.
- Projet-Shadow baseline alignment (2027-01-01, docs-only on
  `docs/align-projet-shadow-baseline`, pending validation): new
  [ADR-0026](docs/adr/0026-projet-shadow-rename-and-runtime-identifiers.md)
  (display name `Projet-Shadow`, repository/local slug `projet-shadow`, stable
  `pentx` runtime identifiers) and
  [ADR-0027](docs/adr/0027-modular-monorepo-in-place.md) (modular monorepo in
  place), French summaries, ADR/plan index rows, and resynchronization of
  current-status sections to `main` at `72cc4c5` (PR #99). E3a.2 merged via
  PR #98 (`b4a6075`), E3a.3 via PR #99 (`72cc4c5`), D5 is merged via PR #94
  (`ff11141`; ADR-0018 Accepted, ADR-0019–0025 Proposed), and D2c remains
  deferred; E3b, E1, and E4 remain proposals. Runtime identifiers (`pentx`,
  `PENTX_*`, `.pentx`, `pentx.py`, `agent/skills/pentx`) and no code,
  `dev-env`, or GitHub settings are changed.
- E2a versioned evolving scope (2026-12-30, merged via PR #95 `773ad50`):
  `scope_versions.py` provides immutable
  hash-chained scope versions, evidence-bearing `scope.propose` proposals,
  bounded auto-inclusion limited to the initial signed mandate, asynchronous
  operator approval with compare-and-swap activation, audited rollback without
  history deletion, and fail-closed denylist/forbidden-zone and integrity
  handling. `risk_gate.py`, `mission.py`, `run_context.py`, and
  `action_executor.py` propagate active scope version/hash into decisions,
  cache fingerprints, execution metadata, action fingerprints, journal details,
  and mission integrity halts; `approval_api.py`, `approval_client.py`, and
  `approval_cli.py` expose scope proposal/version/rollback routes and commands.
  Compatibility aliases cover `initialize(mandate=...)`, `rollback(target=...)`,
  `propose_scope`, and `submit_proposal`; `propose(policy=...)` rejects active
  policy modification. Added `tests/test_scope_versions.py` (13 tests); full
  suite 1458 tests OK.
- Documentation/status hygiene (2026-12-30): `docs/plan/status.md` is the single
  current source of truth (main `c349a54`, Lots 1–3 merged, D2c deferred,
  D5/E1–E4 proposals); README/SKILL/VISION/plan/dev docs now point to it or
  carry consistent current statuses, dated snapshots and the Journal remain
  historical, and branch guidance targets short-lived branches into `main`.
- Runtime packaging hygiene (2026-12-30): `scripts/requirements.txt` declares
  the existing runtime dependencies `requests`, `beautifulsoup4`, and `idna`;
  `tools_check.sh` checks `idna` and references the manifest; SKILL/README
  install guidance is aligned; duplicate `agent/skills/pentx/LICENSE.md` was
  removed while `agent/skills/pentx/LICENSE` is retained.
- Lot 3A-1 engagement mode propagation and findings schema v3 (ADR-0017):
  `findings_schema.py` adds `SCHEMA_VERSION = 3`, legacy `SUPPORTED_SCHEMA_VERSIONS`
  `(1, 2, 3)`, `client`/`lab`/`ctf` mode normalization, fail-closed future
  versions, mode validation on findings/artifacts, forbidden hash-chain fields
  in artifacts, and merge conflict rejection without inventing modes.
  `run_context.py`, `action_executor.py`, `technique_actions.py`,
  `phase_exploit.py`, and `pentx_common.py` propagate context/explicit/artifact
  modes into stored findings and PoCs; legacy v1/v2 findings remain readable
  and v2 additions without a mode stay `Confirmed`.
- Lot 3A-2 store merge and persistence compatibility: `FindingsStore` keeps
  legacy v2 writes without a mode, promotes explicit-mode writes to v3,
  propagates modes through `add()`/`set_poc()`/directory merges, rejects
  conflicts without rewriting sources, and fails closed on future archive
  schema versions.
- Lot 3B evidence audit journal: `audit_journal.py` (compatibility surface
  `evidence_audit.py`) implements the private, locked, append-only,
  hash-chained `evidence_audit.jsonl` (`SCHEMA_VERSION = 1`,
  `GENESIS_HASH = "0" * 64`) with canonical hashing, bounded secret/raw-field
  rejection, typed errors, and chain verification. `FindingsStore` journals
  `artifact_stored`, `artifact_refreshed`, `artifact_prune_intent`,
  `artifact_pruned`, `proposal_prune_intent`, and `proposal_pruned`; corrupt
  chains or failed appends block writes and prunes, while read-only checks
  create no ledger files.
- Lot 3C documentation alignment: new ADR-0017 and French summary, updated
  ADR index, design/plan/status/backlog/risk/acceptance/release/testing docs,
  README/SKILL/CHANGELOG, and expanded `test_docs_consistency.py` assertions
  binding schema/mode/journal constants and ADR-0017 references to runtime
  contracts.
- Lot 2B evidence packaging contracts (ADR-0016):
  `FindingsStore._store_artifact()` verifies every declared SHA-256 alias
  (`artifact_sha256`, `sha256`, legacy `hash`) against persisted bytes before
  writing, raises `EvidenceArtifactError` on malformed or divergent values, and
  stores canonical `artifact_sha256`/`sha256`/`artifact_path` metadata; public
  ingestion keeps the fail-closed `Confirmed` → `Suspected` downgrade without
  repair or raw persistence. `set_poc()` is idempotent for unchanged content
  and metadata (preserves timestamps, skips evidence rewrite and `_save()`),
  preserves timestamps on metadata-only changes, and refreshes coherent UTC
  `timestamp`/`captured_at` on content changes without adding chain/compaction
  fields. `make_evidence_artifact()` records the sorted unique redaction pattern
  union across raw output, command, and target, while existing
  `redaction.applied = false` markers remain fail-closed.
- Pentx Autonomy documentation under `docs/`: vision, glossary, ADRs, design
  documents, sprint plans, runbooks, engineering rules, JSON schemas, and Mermaid
  diagrams.
- French operator-facing plan and ADR summaries.
- Root contribution and security policies, PR template, and CODEOWNERS.
- S1-1 signed mandate module (`scripts/lib/mandate.py`): canonical JSON,
  HMAC-SHA256 signing/verification, strict schema and time-skew validation,
  typed errors, `policy_hash` binding, and local `~/.pentx/mandate.key` (`0600`)
  with `pentx mandate init`/`--rotate`.
- S1-2 approval ledger v2: versioned hash-chained records with canonical
  `issued_at`, `decision`, `use_limit`, `used_count`, and `revoked_at` fields,
  strict refusal of unmigrated v1 ledgers, and explicit validated atomic
  migration with a `.v1.bak` backup.
- S1-3 complete fail-closed `ScopeResolver` (`scripts/lib/scope_resolver.py`):
  per-root modes (`active`, `passive`, `contextual`, `out`), IDNA 2008,
  IPv4/IPv6/CIDR, CNAME/CDN vhost-only resolution, exclusions, explicit
  wildcards, DNS pinning/rebinding checks, and decision fingerprints integrated
  through `scope_context.py`, `run_context.py`, and `risk_gate.py`.
- S1-4 ephemeral Tier 3 attestation (`scripts/lib/ephemeral_attestation.py`):
  two mandatory signals (ephemeral root plus machine label/tag or network
  TXT/HTTP response bound to the mandate nonce and TTL), replay protection,
  `Auto-Approved-Ephemeral` audit labels, and gate/scope integration.
- S1-5 mandatory mandate enforcement and operator workflow: the mandate is
  verified at every gate/mission/CLI decision, legacy mandate bypasses are
  removed, `--gate-absent`/`GateAbsent` is the explicit audited absence mode,
  the signed amendment store (`mandate_evolution.py`) and four-phase
  questionnaire (`mandate_wizard.py`) support the full `pentx mandate` CLI, and
  S1 was integrated into `feat/pentx-autonomy` via PR #26 (`b8c76ba`).
- S2-1 `RiskBudget` (`scripts/lib/risk_budget.py`): atomic reservations,
  settlements, releases, idempotent consumption, expiry, branch-scoped
  concurrency/destructive/request/detection limits, durable hash-chained JSONL
  ledger, and detection score persistence.
- S2-2 bounded baseline calibration (`scripts/lib/baseline_calibration.py`):
  `GET`/`HEAD`-only probes, configurable five-minute default cap, serial
  low-rate scheduling, timeout clamping, cancellation, strict versioned result
  validation, and deterministic one-request-per-second/concurrency-one fallback.
- S2-3 `DetectionScore` (`scripts/lib/detection_score.py`): versioned signal
  weights for 429/403/503, WAF/challenge, latency, and connection resets,
  normalized `[0, 1]` scoring, immediate adaptive rate reduction, progressive
  recovery only after a stable success window, and AssetGraph-ready
  `budget_signal` draft payloads.
- S2-4 circuit breaker and branch suspension (`scripts/lib/circuit_breaker.py`):
  versioned policy, closed/open/half-open/suspended/stopped states, cooldown
  and re-planification, single half-open recovery probes, sustained 429/503
  trips, Co-Pilot suspension at 80%, Auto-Pilot/stop at 100%, strict per-branch
  `0600` persistence, operator resume/reset, audit transitions, mission/report
  integration, and cache-bypassing gate enforcement.
- S2-5 cost-aware planner v1 (`scripts/lib/planner.py`): versioned policy,
  deterministic base/tier/request/destructive/resistance cost model consuming
  `RiskBudget` status and `DetectionScore`, expected-value and confidence
  thresholds per action, fail-closed budget/integrity filtering, phase-ordered
  value/risk/cost ranking, rejected alternatives with reasons, rationale,
  serializable `Plan`/`PlanAlternative` payloads, and a degraded fallback that
  still enforces every budget limit. Missions now pass gate budget/detection
  status into the planner and record the full plan in decision trace events.
- S3-1 authoritative destruction policy (`scripts/lib/destruction_policy.py`
  and `config/destruction_policy.json`): schema-versioned profiles for all 21
  risk actions with strict validation, `authorization_tier` 0–3, reversibility,
  blast radius, compensation requirements, and allowed themes. `RiskGate`,
  `Planner`, `execution_policy`, `action_registry`, and `technique_card` now
  consume profiles; unknown actions and missing/corrupt profiles fail closed,
  and `compute_policy_hash()` binds the destruction policy into the mandate.
- S3-2 signed destructive windows (`scripts/lib/destructive_window.py`):
  domain-separated HMAC-SHA256 windows bound to mandate, nonce, policy, theme,
  canonical targets/actions, tier, time bounds, and use limit; strict mandate
  and policy limit validation; append-only hash-chained `0600` window store with
  locking, no-symlink checks, atomic single-use consumption, replay/limit/
  revocation denial, and safe audit metadata. `pentx mandate window
  issue|status|revoke` issues and manages windows, and `RiskGate` verifies and
  consumes them before hard-deny with source `signed_window`, reason
  `signed_window_verified`, and label `Signed-Window`.
- S3-3 destructive batch gate (`scripts/lib/destructive_gate.py`):
  canonical domain-separated `pentx.destructive-batch.v1` request hashes;
  strict action/target limits and default-deny validation for wildcards,
  duplicates, mixed themes, unsupported tiers, missing compensation, and
  out-of-scope or unresolved targets; one ledger approval per batch bound to
  its canonical hash, mandate, audit ID, targets, and actions; local branch
  suspension through `BranchCircuitBreaker.suspend()` with explicit operator
  approval and fresh gate evaluation; per-action signed-window or two-signal
  ephemeral verification; atomic single-use approval/window consumption;
  simulation that never consumes authorization or resumes branches; and safe
  audit records without raw signatures. CI safety-module coverage now includes
  `lib/destructive_gate.py`.
- S3-4 verified compensation (`scripts/lib/compensation.py`): strict
  `CompensationPlan`/profile validation and authorization-tier elevation for
  non-restorable Tier 3 plans; timeout-bounded capture, restore, and
  verification adapters; idempotent result cache and concurrency guards;
  hash-chained before/after compensation journal events; operator notification
  and branch suspension on `Compensation-Failed`; and no-op simulation.
  `ActionExecutor` refuses Tier 2/3 actions with missing or invalid plans
  before execution, records plan hashes in gate and batch decisions, runs the
  capture → action → restore/verify sequence, skips destructive tools during
  simulation, and surfaces compensation status/reason codes on
  `ActionResult`. `RiskGate` and `DestructiveBatchGate` expose and bind
  compensation metadata; `MissionController` accepts an optional controller and
  plan mapping; coverage matrices treat compensation failures as blocked; and
  CI safety-module coverage now includes `lib/compensation.py`.
- S3-5 extended branch suspension (`scripts/lib/circuit_breaker.py`,
  `risk_gate.py`, `mission.py`, `mission_report.py`): typed operator-visible
  suspension reasons, scope/timestamp/required-action persistence with legacy
  alias normalization, triggers for scope extension or exclusion changes, tier
  escalation, budget threshold, destructive batches, mandate or policy changes,
  compensation failures, and missing or invalid signed windows. `RiskGate`
  detects mandate and policy changes and invalidates cache; suspended branches
  fail closed while unrelated branches continue. Mission notices and the
  dedicated report section expose suspension details, and resume requires an
  explicit operator action, a verified mandate, and a fresh gate evaluation.
- S4a-5 graph benchmark and privacy hardening (`benchmark_graph.py`,
  `scripts/lib/graph_performance.py`, `planner.py`, mission/report exports):
  reproducible 10k/50k cold/warm graph benchmark with JSON output, CI/Termux
  budgets under ADR-0012, explicit degraded-mode metadata and notices, bounded
  and invalidatable planner cost caches, and atomic `0600` secret-free
  `graph-export.json` artifacts. Merged into `feat/pentx-autonomy` via PR #47
  (`1816fba`).
- S4b-1 through S4b-5 dynamic cost and planner (`dynamic_cost.py`,
  `goal_selectors.py`, `path_search.py`, `planner.py`,
  `decision_rationale.py`): deterministic dynamic cost evaluation, goal
  selectors, A*/Dijkstra and bounded k-shortest alternatives, rationale v1.1,
  and a visible budget-safe greedy fallback with a closed `fallback_reason`.
  Merged into `feat/pentx-autonomy` via PR #48–#52 (`7f0b983` for S4b-5).
- S5-1 business impact and local cost models: merged into `feat/s5-business-ux`
  via PR #54 (`15c7347`). `scripts/lib/business_impact.py` and
  `config/cost_models.json` provide a versioned local catalog, closed
  field/secret validation, and read-only resolution with `Operator-Provided` >
  `Model-Based-Estimate` > `Not-Quantified` precedence on `BusinessAsset`/`Data`
  nodes only; scores and ranges preserve their units without invented conversions
  or values. The planner optionally consumes impact weights through the dynamic
  cost wrapper, degrades with `cost_unavailable` when required impact is missing,
  and records a bounded validated trace in rationale v1.2 (backward-compatible
  with 1.0/1.1).
- S5-2 print-ready executive summary (merged into `feat/s5-business-ux` via PR
  #55, `f2bb154`): `build_exec_summary()` and
  `build_exec_summary_html()` accept optional mission context and render a
  structured A4 one-page HTML sheet plus Markdown mirror covering scope,
  authorization/mandate, findings and evidence status, separate action outcomes,
  labeled business impact/ranges, uncertainties/conflicts/confidence, degraded
  state, data gaps, assumptions, and limitations. Dynamic content is escaped and
  redacted, `Confirmed` without a replayable artifact is downgraded to
  `Suspected`, and `mission_report.write_summary()` regenerates the compact
  summary from findings and mission context instead of appending the full
  Mission Control section.
- S5-3 read-only observatory (merged into `feat/s5-business-ux` via PR #56,
  `c351543`): `lib/observation_service.py` builds a deterministic snapshot from
  mission state, trace/action journal, approval ledger, findings, reports, and
  graph metadata without mutating mission files or inventing mode/values;
  read-only approval-ledger and action-journal helpers are added. `pentx observe`
  renders readable text or the same JSON, while `observation_server.py` and
  `observation_ui/` provide a loopback-only, token-authenticated dashboard with
  bearer rotation, strict CSP/headers, rate limiting, allowlisted reports,
  `sessionStorage`, and no inline script/style. Phase 4 heuristics are surfaced
  as `Suspected`, findings without replayable artifacts are downgraded, and all
  dynamic content is escaped/redacted.
- S5-4 canonical autonomy modes and durable notifications (merged into
  `feat/s5-business-ux` via PR #57, `ba21b61` after green CI):
  `lib/autonomy_mode.py` makes `co_pilot` the default and only allows
  `auto_pilot` through a signed mandate plus an explicit operator
  hash-confirmed `prepare → analyze → commit` workflow, backed by the
  hash-chained `mission/mode-transitions.jsonl` ledger and automatic journaled
  safety downgrades; legacy aliases normalize at boundaries and can never
  activate Auto-Pilot. `lib/notifications.py` adds the durable hash-chained
  `mission/notifications.jsonl` outbox with separate atomic acknowledgements,
  deduplication/conflict detection, and secret redaction. `lib/mode_cli.py`
  exposes `pentx mode` and `pentx notifications`, rejecting agent-originated
  mode transitions. `RiskGate`, `Mission`, `ObservationService`, and the
  observation CLI resolve the confirmed ledger as the single source of truth
  for mode/fallback warnings, notifications, and safety downgrade hooks.
- C1 shared runtime contracts and command service (merged into
  `feat/s5-business-ux` via PR #59, `206ee69`): ADR-0013 immutable
  `ActorRef`, `ExecutionContext`, `BranchLease`, `AgentSpec`,
  `ModuleManifest`, and `KnowledgeRef`; closed immutable `CommandRegistry`;
  `CommandService` with durable single-writer leases, fencing epochs,
  `request_id` idempotency, hash-chained `commands.jsonl`/`leases.jsonl`,
  secret-free audit, and the `branch.resume` pilot preserving mandate, scope,
  gate, approval, and compensation controls. `ObservationService` exposes
  read-only `commands`/`leases` projections (schema `1.1`).
- C2 immutable module registry (merged via PR #60, `ca83cc1`): `ModuleRegistry`
  validates the strict local `config/modules.json` catalog, rejects duplicate
  IDs, missing/cyclic dependencies, duplicate commands, malformed or oversized
  declarations, and secrets; requires exact coherence with `CommandRegistry`
  and exposes read-only `modules`/`agents` projections (schema `1.2`). No
  dynamic registration, import, entrypoint, loading, or authority is added.
- C3 immutable module command bindings (merged via PR #61, `63fd5af`):
  `ModuleBindingRegistry` assigns known modules to registered `CommandSpec`
  objects, rejects missing/extra/duplicate/unknown/ambiguous bindings and
  secrets, binds `mission-core` → `branch.resume`, and revalidates against
  `ModuleRegistry`; `ObservationService` exposes read-only `bindings`
  projections (schema `1.3`) without imports, dynamic loading, or authority.
- C4 operator CLI `pentx command` (merged via PR #63, `44c34cb`): exposes
  `list`, `leases`, `lease acquire`, `lease release`, and `run branch.resume`
  over the closed command service and durable branch leases, with hash-chained
  audit, combined `command`/`observe` help output, lazy `MissionController`
  construction after lease validation and outside replay, and no dynamic
  loading or extra authority. Not included in the S5 tag.
- D4 graph benchmark stability and snapshot performance (merged via PR #64,
  `1819bca`): the default benchmark uses 20 measured samples after 2 unmeasured
  warm-ups, CI validates its JSON output, and snapshot fast paths preserve
  validation, integrity, and secret-scanning semantics.
- D6 documentation drift guardrail (merged via PR #65, `c8c7869`):
  `scripts/tests/test_docs_consistency.py` validates relative links, ADR
  index/summaries, canonical documents, runtime/benchmark constants, and the
  PR-template D6 checklist.
- D1a bounded fail-closed compensation runner (merged via PR #66, `517f34b`):
  `scripts/lib/compensation_runner.py` implements the
  `pentx-compensation-runner/1` protocol with one spawned Python worker per
  operation, allowlisted `module:Class` adapters (`noop` only by default),
  bounded request/response/stderr payloads, secret scanning, timeout and
  cancellation with terminate/kill/reap, typed runner failures, and an
  explicit-opt-in `in-process-explicit` diagnostic runner that is never used
  as a fallback. Covered by runner unit tests and a Termux spawn smoke test.
- D1b compensation controller and runner wiring (ADR-0014; merged via PR #67,
  `9f55d68`): `CompensationController` constructs a
  `SubprocessSpawnRunner` by default and accepts runner/allowlist/import-path
  configuration plus an optional explicit runner; simulation always invokes the
  allowlisted `noop` adapter through the runner even when a real adapter is
  configured; unavailable runners, unlisted adapters, and runner failures map
  to fail-closed compensation errors with no silent in-process fallback.
  `CompensationResult` and journal `after` events expose additive
  `execution_mode`, `explicit_opt_in`, and `fallback_used` traces without
  payloads or secrets; explicitly injected adapter objects remain supported via
  the traced `in-process-explicit` compatibility path. Integration tests cover
  configuration, simulation routing, allowlisted real adapter execution,
  runner unavailability, error mapping, and pre-cancellation.
- D2b-1 storage retention, snapshot v2, and graph compaction (merged via PR
  #70, `3e5eba3`): `scripts/lib/storage_retention.py` provides
  the centralized fail-closed `StorageRetentionConfig` with `CLI > env > config
  > default` precedence, per-field sources, strict byte/boolean parsing,
  rejection of unknown environment variables/keys and enabled auto-purge flags,
  and a lock-protected hash-chained `mission/retention.jsonl` audit ledger.
  `graph_loader.py` writes and reads SQLite snapshot schema v2, keeps v1
  readable without auto-migration, and migrates explicitly with an atomic
  `0600` `.v1.bak` backup. `graph_events.py` and `graph_compaction.py` provide
  threshold or explicit graph compaction with sealed segment archives,
  hash-chained checkpoints, crash-safe pre-switch recovery, and fail-closed
  validation; `graph_ingest.py`, `mission.py`, and `pentx.py` pass through the
  retention options.
- D2b-2 ops rotation, evidence pruning, and storage CLI (merged via PR #71,
  `4136d0a`, squash of `0e72d13` + `1b400a3`):
  `storage_retention.py` rotates `mission/trace.jsonl` and
  `output/gate-audit.jsonl` at complete record boundaries into immutable
  checksummed `<stem>.segment-<seq:06d>.jsonl` archives, audits `ops_rotation`
  seal/removal events, preserves the trace header when its archive is capped,
  and aggregates retained archives for trace, gate-audit, report, and
  observation readers. `pentx_common.py` adds deterministic SHA-256-verified
  evidence inventory and explicit audited `prune_evidence`, including
  `Confirmed`→`Suspected` downgrade and expired unconsumed proposal cleanup.
  `storage_cli.py` and `pentx.py` add `pentx storage status|compact|prune` with
  read-only status, per-field sources, `--confirm` on mutations, deterministic
  JSON, and typed non-zero failures. Validation at merge: 1280 tests OK, 87.6%
  global coverage (93.4% safety), `compileall`, targeted `pyflakes`,
  `test_docs_consistency`, and `git diff --check` pass; CI PR #71 was 7/7 green
  (quality/mypy, CodeQL, analyze, Python 3.11–3.14); `benchmark_planner.py`
  passes, while `benchmark_graph.py` awaits a clean-device run (thermal-throttling
  load+plan p95 failure reproduces on baseline `3e5eba3`).
- D3a legacy wrapper harness audit and contract
  (`docs/dev/legacy-wrapper-harness.md`; documentation-only, no runtime, test,
  CI, or coverage-setting changes): audits the seven modules omitted from the
  core coverage denominator (4,853 lines), with `pentx_common.py` measured
  separately; records the accepted D3 split (D3a contract, D3b hermetic harness,
  D3c dedicated coverage report/floors then progressive reintegration without
  lowering core `>= 85%` or safety `>= 90%`, D3d loopback lab/smoke/4-hour soak
  and manually authorized live runbook), explicit dedicated floors (`>= 70%`
  aggregate and `>= 60%` per legacy wrapper module, `>= 75%` separately for
  `pentx_common.py`), deterministic test seams, isolated security fixes, and
  acceptance criteria. Merged into `main` via PR #73 (`ad35433`).
- D3b hermetic harness and coverage baseline (`scripts/tests/_hermetic_harness.py`,
  `test_hermetic_phases.py`, `test_hermetic_wrappers.py`,
  `test_hermetic_common.py`, `docs/dev/d3b-coverage-baseline.md`): temporary
  fake binaries, loopback-only HTTP fixtures, real `RunContext`/gate/scope
  decisions, parser/error/timeout/injection fixtures, direct `pentx_common.py`
  contracts, and an informational seven-module baseline. Local validation: 23
  hermetic tests OK, full suite 1303 tests OK; six legacy wrappers 84.1%
  (minimum 76.3%), `pentx_common.py` 80.3%, seven-module total 82.7%;
  `pyproject.toml` and core/safety thresholds unchanged. Merged into `main` via
  PR #74 (`239320e`). The four pre-existing production defects found during D3b
  were fixed in separate PRs #77 (`4a93593`), #79 (`3a41b15`), #80 (`78c80e8`),
  and #81 (`b865414`); D3b is closed.
- D3c dedicated legacy coverage job/report (merged via PR #75, `ba699e2`):
  `.github/workflows/tests.yml` adds the `coverage-legacy` job on Python
  3.11–3.14; `scripts/coverage-legacy.toml`, `scripts/check_legacy_coverage.py`,
  and `scripts/tests/test_legacy_coverage.py` enforce `>= 70%` aggregate and
  `>= 60%` per legacy wrapper, `>= 75%` separately for `pentx_common.py`, and a
  fail-closed report; core `>= 85%`, safety `>= 90%`, `pyproject.toml`, and the
  `shell=True` guard remain unchanged; progressive reintegration is complete in
  separate reviewable changes. Local validation: 1313 tests OK, dedicated report
  six wrappers 84.0% aggregate (minimum 76.3%), `pentx_common.py` 80.3%, core
  coverage 87.6%, safety coverage 93.4%; `test_legacy_coverage` 10 tests OK.
  Report in `docs/dev/d3c-coverage-report.md`.
- D3d opt-in loopback lab validation (`scripts/d3d_validation.py`,
  `scripts/tests/test_d3d_validation.py`,
  `docs/dev/d3d-validation-runbook.md`, `.github/workflows/d3d-soak.yml`):
  disabled-by-default runner requiring `--opt-in` or `PENTX_D3D_OPT_IN=1`;
  loopback-only HTTP fixture server and network guard; real signed-mandate,
  safe-mode `RiskGate` and `RunContext` scope authorization with verified
  external denial and Tier 3 refusal; short 2 s smoke default and 4-hour soak
  profile (manual/nightly only, never PR-triggered) cycling
  `ok`/`403`/`429`/`503`/`rate_limit`/`reset` with at most two attempts and
  capped `Retry-After` backoff; duration/timeout, workspace (2/16 MiB),
  memory-growth (64/128 MiB), cleanup, and `/proc/self/fd` leak checks; atomic
  redacted checkpoints and final report with metrics, gate/scope evidence, and
  cleanup status; explicit `--keep-artifacts` retention;
  schedule/`workflow_dispatch` soak workflow with 290-minute timeout and report
  artifact; runbook for smoke, soak, and manual authorized targets requiring
  explicit written authorization and a signed mandate. Merged into `main` via
  PR #76 (`3414ded`; 17 D3d tests, full suite 1330 tests OK at merge, core
  coverage 87.7%, safety coverage 93.4%); D3d is closed.
- Opt-in network isolation and HTTP hardening (PR #77, `4a93593`):
  `pentx.py --offline` blocks all network access including loopback and all
  subprocess execution; `pentx.py --loopback-only` permits Python networking
  only to literal loopback hosts (`localhost`, `127.0.0.0/8`, `::1`), blocks
  external DNS/connections/redirects, and blocks all subprocess execution. The
  flags are mutually exclusive, opt-in, process-wide for the CLI run, restored
  on exit, and implemented in `scripts/lib/network_policy.py`; `--skip-nuclei`
  is now honored, and raw HTTP handling is corrected.
- Opt-in quasi-real loopback validation (PR #78, `4ef177e`):
  `scripts/quasi_real_validation.py` is disabled by default and requires
  `--opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`, supports `--report`, enforces an
  internal loopback guard, never targets an external host, and writes a
  redacted JSON report. It does not accept `--loopback-only`; that flag remains
  the separate `pentx.py` network-isolation mode from PR #77.

### Changed

- D3c first progressive coverage reintegration (merged via PR #83 `0a31a83`):
  `lib/owscan_wrapper.py` removed from `scripts/pyproject.toml` core `omit`;
  `scripts/tests/test_owscan_wrapper.py` adds 4 direct contract tests and
  `scripts/tests/test_legacy_coverage.py` checks the reduced omit list while
  keeping the module in the dedicated legacy report. Core coverage 87.7%
  (`>= 85%`), safety 93.4% (`>= 90%`), `owscan_wrapper.py` 91/91 (100.0%),
  dedicated six-wrapper aggregate 84.1%, `pentx_common.py` 80.9%, full suite
  1363 tests OK; `ruff`, `mypy`, `bandit`, `compileall`, and
  `benchmark_planner.py` pass. Remaining excluded modules stay unchanged.
- D3c second progressive coverage reintegration (merged via PR #84 `61b8834`):
  `lib/tool_manager.py` removed from `scripts/pyproject.toml` core `omit`;
  existing direct `ToolManagerHermeticTests` and `test_security_hygiene.py`
  checks cover the wrapper and `scripts/tests/test_legacy_coverage.py` checks
  the reduced omit list while keeping the module in the dedicated legacy
  report. Core coverage 87.8% (35049 statements, 4293 missed; `>= 85%`), safety
  93.4% (`>= 90%`), `tool_manager.py` 126/131 (96.2%), dedicated six-wrapper
  aggregate 84.1%, `pentx_common.py` 80.9%, full suite 1363 tests OK; `ruff`,
  `mypy`, `bandit`, `compileall`, and `benchmark_planner.py` pass. Remaining
  excluded modules stay unchanged.
- D3c third progressive coverage reintegration (merged via PR #85 `32f3015`):
  `lib/pentx_common.py` removed from `scripts/pyproject.toml` core `omit`,
  leaving only `lib/phase_*.py`; existing direct and indirect tests cover the
  module (807/998 statements, 80.9%) and `scripts/tests/test_legacy_coverage.py`
  checks the reduced omit list while keeping the module in the separate
  dedicated report. Core coverage 87.6% (36047 statements, 4482 missed;
  `>= 85%`), safety 93.4% (`>= 90%`), dedicated six-wrapper aggregate 84.1%,
  `pentx_common.py` 80.9%, full suite 1363 tests OK; `ruff`, `mypy`, `bandit`,
  `compileall`, `test_docs_consistency.py`, and `benchmark_planner.py` pass.
  Remaining excluded modules are the four phase modules at the time of that
  step; the next step reintegrates `phase_scan.py`.
- D3c fourth progressive coverage reintegration (merged via PR #86 `03f2fd7`):
  `lib/phase_scan.py` removed from `scripts/pyproject.toml` core `omit`,
  leaving only `lib/phase_recon.py`, `lib/phase_exploit.py`, and
  `lib/phase_vuln.py` excluded; existing direct and indirect tests cover the
  module (336/379 statements, 88.7%) and `scripts/tests/test_legacy_coverage.py`
  checks the reduced explicit omit list while keeping the module in the
  dedicated legacy report. Core coverage 87.6% (36426 statements, 4527 missed;
  `>= 85%`), safety 93.4% (`>= 90%`, 11388 statements, 746 missed), dedicated
  six-wrapper aggregate 84.1%, `pentx_common.py` 80.9%, full suite 1363 tests
  OK; `ruff`, `mypy`, `bandit`, `compileall`, `test_docs_consistency.py`, and
  `benchmark_planner.py` pass. Remaining excluded modules were
  `phase_recon.py`, `phase_exploit.py`, and `phase_vuln.py`.
- D3c fifth progressive coverage reintegration (merged via PR #87 `7485490`):
  `lib/phase_recon.py` removed from `scripts/pyproject.toml` core `omit`,
  leaving only `lib/phase_exploit.py` and `lib/phase_vuln.py` excluded;
  existing direct and indirect tests cover the module (306/366 statements,
  83.6%) and `scripts/tests/test_legacy_coverage.py` checks the two-module
  omit list (including absence of `lib/phase_recon.py`) while keeping the
  module in the dedicated legacy report. Core coverage 87.5% (36792 statements,
  4585 missed; `>= 85%`), safety 93.4% (`>= 90%`, 11388 statements, 746
  missed), dedicated six-wrapper aggregate 84.1%, `pentx_common.py` 80.9%,
  full suite 1363 tests OK; `ruff`, `mypy`, `bandit`, `compileall`,
  `test_docs_consistency.py`, and `benchmark_planner.py` pass. Remaining
  excluded modules were `phase_exploit.py` and `phase_vuln.py`.
- D3c sixth progressive coverage reintegration (merged via PR #88 `f3bdc93`):
  `lib/phase_exploit.py` removed from `scripts/pyproject.toml` core `omit`,
  leaving only `lib/phase_vuln.py` excluded; existing direct and indirect tests
  cover the module (218/275 statements, 79.3%) and
  `scripts/tests/test_legacy_coverage.py` checks the one-module omit list
  (including absence of `lib/phase_exploit.py`) while keeping the module in the
  dedicated legacy report. Core coverage 87.5% (37067 statements, 4644 missed;
  `>= 85%`), safety 93.4% (`>= 90%`, 11388 statements, 746 missed), dedicated
  six-wrapper aggregate 84.1%, `pentx_common.py` 80.9%, full suite 1363 tests
  OK; `ruff`, `mypy`, `bandit`, `compileall`, `test_docs_consistency.py`, and
  `benchmark_planner.py` pass.
- D3c seventh and final progressive coverage reintegration (merged via PR #89 `5f1df3d`):
  `lib/phase_vuln.py` removed from `scripts/pyproject.toml` core `omit`,
  leaving `omit = []`; existing direct and indirect tests cover the module
  (330/432 statements, 76.4%) and `scripts/tests/test_legacy_coverage.py`
  checks the empty omit list (including absence of `lib/phase_vuln.py`) while
  keeping the module in the dedicated legacy report. Core coverage 87.3%
  (37499 statements, 4746 missed; `>= 85%`), safety 93.4% (`>= 90%`, 11388
  statements, 746 missed), dedicated six-wrapper aggregate 84.1%,
  `pentx_common.py` 80.9%, full suite 1363 tests OK; `ruff`, `mypy`, `bandit`,
  `compileall`, `test_docs_consistency.py`, and `benchmark_planner.py` pass.
  No legacy module remains excluded; D3c progressive reintegration is complete
  and merged via PR #89 (`5f1df3d`).
- S5/C4/D4/D6/D1/D2 documentation alignment (documentation; runtime changes
  only in D1b and D2b-1): status, backlog, acceptance criteria, release
  gate/checklist, implementation plan, architecture, interfaces, ADR-0013,
  ADR-0014, ADR-0015, testing, risks, READMEs, SKILL, and CHANGELOG record PR
  #54–#70, S5 promotion to `main` via PR #62 (`66a2416`, tag
  `pentx-autonomy-s5`), C4 (`pentx command`) merged via PR #63 (`44c34cb`), D4
  merged via PR #64 (`1819bca`), D6 merged via PR #65 (`c8c7869`), D1a merged
  via PR #66 (`517f34b`), D1b merged via PR #67 (`9f55d68`), D1 closeout merged
  via PR #68 (`006f83b`), D2a (ADR-0015, docs-only) merged via PR #69
  (`7746dad`), D2b-1 merged via PR #70 (`3e5eba3`), and D2b-2 merged via PR #71
  (`4136d0a`, squash of `0e72d13` + `1b400a3`), completing D2 (D2c deferred).
  The S5 tag
  does not include `pentx command`. D3 is validated and split into D3a–D3d:
  D3a is the docs-only audit/contract above (merged via PR #73 `ad35433`), D3b
  (hermetic harness and baseline) is merged via PR #74 (`239320e`), D3c
  (dedicated coverage job/report) is merged via PR #75 (`ba699e2`) with
  progressive reintegration complete (`owscan_wrapper.py` merged via PR #83
  `0a31a83`; `tool_manager.py` merged via PR #84 `61b8834`; `pentx_common.py`
  merged via PR #85 `32f3015`; `phase_scan.py` merged via PR #86 `03f2fd7`,
  `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via
  PR #88 `f3bdc93`, final `phase_vuln.py` merged via PR #89 (`5f1df3d`)), and D3d (opt-in
  loopback lab/smoke/soak and manual
  authorized-target runbook) is merged via PR #76 (`3414ded`; 17 D3d tests,
  1330 tests OK at merge). The four D3b defects are fixed by PR #77 (`4a93593`),
  PR #79 (`3a41b15`), PR #80 (`78c80e8`), and PR #81 (`b865414`); PR #78
  (`4ef177e`) adds opt-in quasi-real loopback validation
  (`scripts/quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`,
  internal loopback guard, redacted JSON report), while `--loopback-only`
  remains the separate `pentx.py` network-isolation mode from PR #77. D3b and
  D3d are closed; D3c is closed with all seven legacy modules reintegrated and
  the final `phase_vuln.py` change merged via PR #89 (`5f1df3d`). D4 is merged via PR #64 (`1819bca`) and
  is no longer a proposal; D5 and E1–E4 are recorded only as proposals to
  validate (no implementation commitment), including the D5
  artex-phantom-inspired
  scope-proposal, mandatory traffic
  proxy, sandboxed shell/Kali, two-stage dynamic tooling, and persistent
  event-driven planner/bounded orchestration concepts; no AGPL code is
  imported.
- S5-5 documentation honesty and release readiness (documentation-only; no
  runtime behavior change): README, SKILL, reporting design, status, and release
  docs now state that `--swarm`/`--obscura` are unavailable and explicitly
  rejected, that execution is single-agent/single-mission-branch (`branch_id`
  defaults to `main`) rather than parallel orchestration, that Phase 4 heuristic
  JSON outputs remain `Suspected`, and that any `Confirmed` finding without a
  valid replayable artifact is normalized/downgraded to `Suspected`. The release
  checklist now records reproducible verification commands, local Termux
  evidence, known limitations, completed CI/review, and security
  review/demo, promotion, and tag steps, completed via PR #62 (`66a2416`).
- Documentation now defines the normative target doctrine: Mandate + Risk Budget
  + Delta, Co-Pilot default, fail-closed scope, two-signal ephemeral Tier 3,
  evidence-backed reporting, and bounded performance.
- CI runs on the `feat/pentx-autonomy` program branch (and was extended to the
  S0–S3 safety modules).
- `RiskGate` and `RiskManager` estimate and consume risk budget per action,
  including cache hits, high-risk allows, ephemeral Tier 3, and human-approved
  decisions; `PLAN` approvals do not consume budget, and feedback updates the
  persisted detection score. Calibration policy is configured in
  `config/gate_policy.json`; `RiskGate.apply_calibration()` caps profiles
  fail-closed and invalidates cache/epoch with audit, while missions run and
  persist calibration before active actions and include it in the mission
  summary. Detection feedback persists the versioned score, records signals
  and policy metadata in audit/result payloads, recognizes reset observations
  in executor resistance, and exposes mission resistance metadata with a draft
  AssetGraph `budget_signal`; `config/gate_policy.json` configures the
  `detection_score` policy. S2-4 adds the `circuit_breaker` policy section,
  bypasses cached decisions outside `closed`, permits recovery probes to skip
  only the detection-score ceiling while retaining all other budget limits,
  blocks resumed missions whose breaker is still unavailable, and exposes
  breaker/suspension status in mission state and the escaped
  `Circuit Breaker & Suspension` report section. S2-5 makes
  `Planner.next_action()` delegate to `plan()` while preserving
  `pending_core()` and phase progression for existing mission and benchmark
  flows; decision trace events include an optional `plan` payload.

### Fixed

- `pentx.py --help` now uses `RawDescriptionHelpFormatter` with an explicit
  multi-line epilogue, preserving the full `pentx.py observe --mission-dir ...`
  line and documenting `pentx.py command ...` without wrapping corruption.
- `command_cli.py` now constructs `MissionController` lazily via
  `_LazyMissionController` only inside `resume_branch` after lease validation
  and outside replay, so replay and lease-conflict paths neither instantiate the
  controller nor mutate mission files.
- Mission Control reports now preserve canonical action outcomes
  (`Executed`, `Compensated`, `Simulated`, `Suspended`, `Denied`,
  `Compensation-Failed`) through `ActionResult.outcome` and
  `ActionResult.to_dict()["outcome"]`, an `## Action Outcomes` count table, and
  the OODA timeline, with deterministic fallback for persisted legacy action
  history. Action outcomes remain separate from finding statuses
  (`Suspected`/`Confirmed`).
- `phase_scan` secret findings now persist a redacted placeholder and match
  length instead of the raw secret value, and omit the raw response from PoC
  evidence; raw socket and TLS-check contexts enforce TLS 1.2 minimum; open
  redirect detection parses the `Location` hostname instead of substring
  matching. This clears the legacy CodeQL alerts exposed when the S3 promotion
  branch is compared with `main`.
- `tool_manager.onex_install()` no longer reports success solely on `rc == 0`;
  the installed binary must be available in `PATH`, preventing false positives
  when onex exits cleanly without installing the tool.
- `pentx.py --tools` now dispatches through `tool_manager.main(argv)` instead
  of importing the nonexistent `main` symbol, and tool manager CLI errors are
  propagated as a nonzero exit status.
- `_http_raw` now terminates bodyless requests correctly and reports the actual
  HTTP status; `--skip-nuclei` is respected by the scan path (PR #77,
  `4a93593`).
- `phase_exploit._gate_profile` now applies `gate.require` check(s) before using
  a cached runtime profile (PR #79, `3a41b15`).
- `phase_scan.parse_nmap` now reads the `portid` XML attribute so open-port and
  vulnerability findings retain their port instead of `port=0` (PR #80,
  `78c80e8`).
- `phase_vuln.csrf_checks` now guards the optional `BeautifulSoup` import and
  preserves CSRF checks when `bs4` is unavailable (PR #81, `b865414`).

### Security

- Documents the remediation plan for advisory scope, approval replay, ledger
  integrity, unauthenticated API, unverified findings, and secret leakage.
- Risk budget checks and durable consumption fail closed on exceeded limits,
  malformed reservations, missing ledgers, or hash-chain corruption.
- Calibration rejects credentials, control characters, invalid ports, and
  non-HTTP(S) URLs; output samples and error reasons redact sensitive data.
  Missing, malformed, failed, or cancelled calibration forces one
  request/second and concurrency one, including missions without a calibrator.
- Circuit breaker state is branch-scoped, atomically persisted `0600`, strictly
  validated on restore, and fails closed on corruption, cross-branch data, or
  invalid policy; recovery probes bypass only the detection-score ceiling.
- Signed destructive windows use canonical domain-separated HMAC-SHA256,
  bind every security-relevant field to the verified mandate and policy, keep
  raw signatures out of gate audit output, reject replay/expiry/revocation and
  unsafe storage, and consume atomically under lock before execution.
- Destructive batches fail closed on tampered hashes or approval metadata,
  policy/mandate mismatches, missing or invalid authorization signals, and
  approval/window consumption failures; simulation and missing ephemeral
  signals never execute or resume the suspended branch.
- S3 closure review found no dangerous execution primitives (`eval`, `exec`,
  `os.system`, `shell=True`, `subprocess`, `pickle`, `yaml.load`) or network
  calls in the destruction modules; `WindowStore` uses threading and `fcntl`
  locking, a hash chain, and `0600` permissions. Residual risk R-21 is tracked:
  compensation timeouts use a daemon thread that cannot kill a blocked adapter,
  so timeouts fail closed as `Compensation-Failed` with branch suspension and
  adapters must honor cancellation.
- S4a-1 through S4a-3 AssetGraph core: event-sourced node/edge model
  (`scripts/lib/asset_graph.py`), hash-chained JSONL graph events with fsync,
  SQLite snapshots and fail-closed replay/loader (`graph_events.py`,
  `graph_loader.py`), discovery/scan/vuln ingestion and multi-level correlation
  (`graph_ingest.py`), and mission/report graph lifecycle integration. Merged
  into `feat/pentx-autonomy` via PR #44 and #45 (`545935f`).
- S4a-4 confidence and invalidation (merged via PR #46 at `fb3f1e0`):
  versioned noisy-OR confidence with
  source trust, source/artifact deduplication, per-family cap, deterministic
  freshness decay, conflict penalty, fail-closed invalid signals, and
  per-action `min_confidence` overrides; graph ingestion persists/idempotently
  merges confidence signals, reconciles policy versions, refreshes stale facts,
  and journals invalidations; evidence invalidation updates dependents and
  supersession; planner/mission propagate graph confidence, mark motivated
  disambiguation, and invalidate on policy/scope/mandate/evidence changes;
  dedicated tests cover ADR-0007, graph invalidation, stale facts, planner, and
  mission integration.

### Notes

- Phase 0 changes documentation only; runtime behavior was unchanged.
- Phase 0 and Sprints S0–S4b are complete. S0 (`a1df4e7`, PR #20) and S3
  (`d08bfbd`, PR #40) are promoted to `main` under tags `pentx-autonomy-s0` and
  `pentx-autonomy-s3`; S1 (PR #26) and S2 (PR #27–#32) shipped in the S3
  milestone. S3 closure PR #39 (`399d35e`), CodeQL hardening PR #41 (`83dae0e`,
  818 tests green), and sync PR #42 (`88cacd0`) preceded the promotion.
- Sprint 4a was closed via PR #47 (`1816fba`, S4a-5) and Sprint 4b via PR #48–#52
  (`7f0b983` for S4b-5); both are merged into `feat/pentx-autonomy` and have no
  separate `main` gate.
- Sprint 5 tasks and C1–C3 are complete on `feat/s5-business-ux`: S5-1 via PR #54
  (`15c7347`), S5-2 via PR #55 (`f2bb154`), S5-3 via PR #56 (`c351543`), S5-4
  via PR #57 (`ba21b61`), S5-5 via PR
  [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`),
  C1 via PR #59 (`206ee69`), C2 via PR #60 (`ca83cc1`), and C3 via PR #61
  (`63fd5af`). S5 including C1–C3 is promoted to `main` via PR #62 (`66a2416`,
  tag `pentx-autonomy-s5`); the S5 tag does not include `pentx command`.
- C4 (`pentx command`) was merged into `main` via PR #63 (`44c34cb`) after S5
  and is not part of `pentx-autonomy-s5`. The `pentx.py` help regression and
  the premature `MissionController` instantiation at `command_cli.py:454` were
  fixed before merge. D4 was merged via PR #64 (`1819bca`), D6 via PR #65
  (`c8c7869`), D1a via PR #66 (`517f34b`), D1b via PR #67 (`9f55d68`), and D1
  closeout via PR #68 (`006f83b`) (ADR-0014).
- S5 release notes (`pentx-autonomy-s5`, promoted via PR #62): this release
  delivers business-impact labels/ranges, the A4 executive summary, the
  read-only `pentx observe` CLI/dashboard, canonical Co-Pilot/Auto-Pilot modes
  with durable notifications, documentation honesty/release readiness, and
  internal C1–C3 runtime foundations (shared contracts, closed command service,
  immutable module registry/bindings, read-only observation projections). S5-5
  itself has no runtime, CLI, or API migration. Known limitations: there is one
  agent and one mission branch (`branch_id` defaults to `main`);
  `--swarm`/`--obscura` are rejected; the S5 tag does not include `pentx
  command` (C4 was delivered separately and merged via PR #63 after S5); Phase 4
  heuristic outputs remain `Suspected`; the CI graph-benchmark margin on Python
  3.12 is tight (first S5-5 run measured p95 896.457 ms against the 750 ms CI
  budget and passed on rerun; subsequently addressed by D4, PR #64). Security
  review, controlled gate demo, promotion through `feat/pentx-autonomy` to
  `main`, and tag creation are complete via PR #62.
- D2a (ADR-0015) is complete and merged into `main` via PR #69 (`7746dad`,
  docs-only): centralized fail-closed `StorageRetentionConfig` contract (8 MiB
  / 4 archives ops, 64 MiB or explicit graph compaction without archive
  deletion, no automatic audit/graph/evidence purge, planned thresholds and
  sources in `pentx storage status`), SQLite snapshot v2 with explicit
  migration, and retention audit ledger. D2b-1 (config runtime, ledger,
  snapshot v2/migration, graph compaction) is merged via PR #70 (`3e5eba3`).
  D2b-2 (ops rotation, evidence pruning, `pentx storage` CLI) is merged via PR
  #71 (`4136d0a`, squash of `0e72d13` + `1b400a3`; 1280 tests, 87.6% coverage,
  CI 7/7 green), completing D2 (D2c deferred); planner benchmark OK, graph
  benchmark pending clean-device confirmation under thermal throttling.
- D3 is validated and split into D3a–D3d: D3a is merged via PR #73 (`ad35433`,
  docs-only audit/contract in `docs/dev/legacy-wrapper-harness.md`; no runtime,
  test, CI, or coverage-setting changes), D3b (hermetic harness and baseline in
  `docs/dev/d3b-coverage-baseline.md`) is merged via PR #74 (`239320e`), D3c
  (dedicated coverage job/report in `docs/dev/d3c-coverage-report.md`) is
  merged via PR #75 (`ba699e2`) with progressive reintegration complete
  (`owscan_wrapper.py` merged via PR #83 `0a31a83`; `tool_manager.py` merged
  via PR #84 `61b8834`; `pentx_common.py` merged via PR #85 `32f3015`;
  `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` merged via PR #89 (`5f1df3d`)), and D3d (opt-in
  loopback lab/smoke/soak and manual authorized-target
  runbook in
  `docs/dev/d3d-validation-runbook.md`) is merged via PR #76 (`3414ded`; 17 D3d
  tests, 1330 tests OK at merge). The four D3b defects are fixed by PR #77
  (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`), and PR #81 (`b865414`);
  PR #78 (`4ef177e`) adds opt-in quasi-real loopback validation
  (`scripts/quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`,
  internal loopback guard, redacted JSON report), while `--loopback-only`
  remains the separate `pentx.py` network-isolation mode from PR #77. D3b and
  D3d are closed; D3c is closed with all seven legacy modules reintegrated and
  the final `phase_vuln.py` change merged via PR #89 (`5f1df3d`). D4 is merged via PR #64 (`1819bca`) and
  is not a proposal; D5 and E1–E4 (including D5 adaptations inspired by
  `artex-phantom`) are proposals to validate only. D6 (PR #65), D1 (ADR-0014;
  D1a PR #66, D1b PR #67, closeout PR #68), D2a (ADR-0015, docs-only, PR #69),
  D2b-1 (PR #70, merged), D2b-2 (PR #71, merged), D3a–D3d (PRs #73–#81, #83–#89),
  and lots 1–3 (PRs #90–#92)
  are tracked separately; `main` is at `c349a54` (updated 2026-12-30). No
  implementation, schedule, or priority is committed for proposals. No AGPL
  code is imported.
