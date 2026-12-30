# Pentx Autonomy Documentation

Status: **Sprints 0–5, C1–C4, D1, D2, D4, and D6 are complete; D3b/D3d are closed and D3c progressive reintegration is complete (`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py` merged via PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`, `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review); S0, S3, and S5 are promoted to `main` under tags `pentx-autonomy-s0`, `pentx-autonomy-s3`, and `pentx-autonomy-s5` (S1/S2 shipped in S3; S4a/S4b in the programme branch). C4 (`pentx command`) is merged into `main` via PR #63 (`44c34cb`); D4 (benchmark stability and graph snapshot performance) via PR #64 (`1819bca`); D6 (documentation drift guardrail) via PR #65 (`c8c7869`). D1 (compensation runner and controller wiring, ADR-0014) is complete: D1a is merged via PR #66 (`517f34b`), D1b via PR #67 (`9f55d68`), and D1 closeout via PR #68 (`006f83b`) and D2a (retention/compaction and configuration contract, ADR-0015, docs-only) via PR #69 (`7746dad`). D2b-1 (fail-closed `StorageRetentionConfig` with sources, hash-chained `mission/retention.jsonl` ledger, SQLite snapshot v2 with explicit migration/`.v1.bak`, checkpointed graph compaction with immutable archives) is merged into `main` via PR #70 (`3e5eba3`). D2b-2 (ops rotation, evidence pruning, `pentx storage status|compact|prune` CLI) is merged into `main` via PR #71 (`4136d0a`, squash of `0e72d13` + `1b400a3`; 1280 tests, 87.6% coverage, CI 7/7 green). D2 is complete; D2c (generic rotation of other audit chains) is deferred. Planner benchmark passes; graph benchmark remains pending clean-device confirmation under thermal throttling. D3 is validated and split into D3a–D3d: D3a (docs-only audit/contract, `dev/legacy-wrapper-harness.md`) is merged via PR #73 (`ad35433`); D3b (hermetic harness and informational coverage baseline, `dev/d3b-coverage-baseline.md`) is merged via PR #74 (`239320e`); D3c (dedicated coverage job/report, `dev/d3c-coverage-report.md`) is merged via PR #75 (`ba699e2`), with progressive reintegration in separate changes (`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py` merged via PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`, `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review); D3d (opt-in loopback lab, short smoke, 4-hour soak, and manual runbook in `dev/d3d-validation-runbook.md`) is merged via PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge). Four pre-existing D3b defects are fixed by PR #77 (`4a93593`, raw HTTP, `--skip-nuclei`, opt-in `--offline`/`--loopback-only` network isolation), PR #79 (`3a41b15`, gate profile before runtime profile), PR #80 (`78c80e8`, nmap XML `portid`), and PR #81 (`b865414`, guarded BeautifulSoup import with CSRF protection); PR #78 (`4ef177e`) adds opt-in quasi-real loopback validation (`scripts/quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`), disabled by default, with an internal loopback guard and redacted JSON report, while `--loopback-only` remains the separate `pentx.py` network-isolation mode from PR #77. D3b and D3d are closed; D3c is closed with all seven legacy modules reintegrated, and the final `phase_vuln.py` change is pending review. D4 is merged via PR #64 (`1819bca`) and is no longer a proposal; D5 and E1–E4 remain proposals only. `main` is at `f3bdc93` (updated 2026-12-28).**

> **Lot 3 evidence contracts (2026-12-30):** findings now use schema v3 with
> explicit `client`/`lab`/`ctf` `engagement_mode` propagation, legacy v1/v2
> compatibility without invented modes, fail-closed conflict/future-version
> handling, and the hash-chained `evidence_audit.jsonl` lifecycle journal
> ([ADR-0017](adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md)).
> Lots 3A-1, 3A-2, and 3B are committed on `feat/lot3-schema-audit`; Lot 3C
> aligns ADR/design/plan/operator documentation and consistency tests.

This directory defines the target architecture, safety doctrine, delivery plan,
and engineering rules for the Pentx Autonomy program. It is the normative
reference for the changes delivered on `feat/pentx-autonomy`.

> **Safety notice.** Pentx is intended only for targets for which the operator
> has explicit written authorization. The target design is fail-closed: scope,
> mandate, budget, and evidence checks must deny rather than silently continue.
> The current implementation delivers the S0–S5 layers, C1–C4, D1, D4, and D6
> on `main` (S5 at `66a2416`, tag `pentx-autonomy-s5`; C4 via PR #63 at
> `44c34cb`; D4 via PR #64 at `1819bca`; D6 via PR #65 at `c8c7869`; D1a via PR
> #66 at `517f34b`; D1b via PR #67 at `9f55d68`; D1 closeout via PR #68 at
> `006f83b`). C1–C3 add runtime contracts, the closed command service, the
> immutable module registry, and immutable bindings without dynamic loading or
> extra authority; C4 adds the `pentx command` operator CLI over that service
> and durable leases. D6 adds the documentation drift guardrail. D1 (ADR-0014)
> adds a bounded compensation runner and controller wiring: D1a is merged via
> PR #66, D1b via PR #67, D1 closeout via PR #68 (`006f83b`), and D2a
> (ADR-0015, docs-only) via PR #69 (`7746dad`). D2b-1 (runtime fail-closed
> `StorageRetentionConfig` with sources, ledger `mission/retention.jsonl`,
> snapshot v2 with explicit migration/`.v1.bak`, and checkpointed graph
> compaction with immutable archives) is merged into `main` via PR #70
> (`3e5eba3`). D2b-2 (ops rotation, evidence pruning, `pentx storage
> status|compact|prune` CLI) is merged into `main` via PR #71 (`4136d0a`,
> squash of `0e72d13` + `1b400a3`; 1280 tests, 87.6% coverage, CI 7/7 green).
> D2 is complete; D2c (generic rotation of other audit chains) is deferred.
> Planner benchmark passes; graph benchmark remains pending clean-device
> confirmation under thermal throttling. It does not yet satisfy the full
> target:
> D3 is validated and split into D3a–D3d; D3a (docs-only audit/contract in
> [`dev/legacy-wrapper-harness.md`](dev/legacy-wrapper-harness.md)) is merged
> via PR #73 (`ad35433`), D3b (hermetic harness and baseline in
> [`dev/d3b-coverage-baseline.md`](dev/d3b-coverage-baseline.md)) is merged via
> PR #74 (`239320e`), D3c (dedicated coverage job/report in
> [`dev/d3c-coverage-report.md`](dev/d3c-coverage-report.md)) is merged via PR
> #75 (`ba699e2`) with progressive reintegration in separate changes
> (`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py` merged
> via PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`, `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review), and D3d (opt-in
> loopback lab, short smoke, 4-hour soak, and
> manual runbook in [`dev/d3d-validation-runbook.md`](dev/d3d-validation-runbook.md))
> is merged via PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge). Four
> pre-existing D3b defects are fixed by PR #77 (`4a93593`, raw HTTP,
> `--skip-nuclei`, opt-in `--offline`/`--loopback-only` network isolation),
> PR #79 (`3a41b15`, gate profile before runtime profile), PR #80 (`78c80e8`,
> nmap XML `portid`), and PR #81 (`b865414`, guarded BeautifulSoup import with
> CSRF protection). PR #78 (`4ef177e`) adds opt-in quasi-real loopback
> validation (`scripts/quasi_real_validation.py --opt-in` or
> `PENTX_QUASI_REAL_OPT_IN=1`), disabled by default, with an internal loopback
> guard and redacted JSON report; `--loopback-only` remains the separate
> opt-in `pentx.py` network-isolation mode from PR #77. D3b and D3d are closed;
> D3c is closed with all seven legacy modules reintegrated, and the final
> `phase_vuln.py` change is pending review. D4 is merged via PR #64 (`1819bca`)
> and is no longer a proposal; D5 and E1–E4 remain proposals only. `main` is at
> `f3bdc93` (updated 2026-12-28). See
> [`VISION.md`](VISION.md)
> and the accepted ADRs.

## Normative order

When documents disagree, apply this order:

1. Runtime mandate and policy files supplied for a mission.
2. Accepted ADRs in [`adr/`](adr/README.md).
3. Design documents in [`design/`](design/).
4. Delivery plans in [`plan/`](plan/).
5. README, SKILL, and marketing material.

Code must be changed when it conflicts with an accepted ADR. An ADR is changed
only by a new superseding ADR.

## Documentation map

| Area | Purpose | Language |
|---|---|---|
| [`VISION.md`](VISION.md) | Objective, principles, scope, non-goals, success criteria | English |
| [`GLOSSARY.md`](GLOSSARY.md) | Shared vocabulary for doctrine and architecture | English |
| [`adr/`](adr/README.md) | Accepted architecture and safety decisions | English |
| [`design/`](design/) | Architecture, data model, state machines, threat model, module contracts | English |
| [`plan/`](plan/README.md) | Operator-facing status, sprint plans, backlog, acceptance criteria, French ADR summaries | French |
| [`ops/`](ops/) | Mission, approval API, recovery, and dashboard runbooks | English |
| [`dev/`](dev/) | Contribution workflow, coding standards, testing, legacy wrapper harness contract, security review, release | English |
| [`schemas/`](schemas/) | JSON Schemas for mandates, graph events, budgets, action profiles, business context, cost models | JSON Schema |
| [`diagrams/`](diagrams/) | Mermaid source diagrams | Mermaid |

## Current program status

- Phase 0: documentation bootstrap merged into `feat/pentx-autonomy` via PR #7.
- Sprint 0: S0-1 through S0-8 and S0-T are complete (gate merged via PR #19,
  `4149c25`); the milestone was merged into `main` via squash PR #20
  (`a1df4e7`) with tag `pentx-autonomy-s0`.
- Sprint 1: S1-1 through S1-5 are complete (PR #21–#25) and merged into
  `feat/pentx-autonomy` via PR #26 (`b8c76ba`), then shipped to `main` in the S3
  promotion. The runtime verifies a signed HMAC-SHA256 mandate at every
  gate/mission/CLI decision, enforces the versioned hash-chained approval ledger
  v2 with strict v1 refusal and explicit validated migration, resolves the
  complete fail-closed scope (per-root modes, IDNA 2008, IPv4/IPv6/CIDR,
  CNAME/CDN vhost, exclusions, DNS pinning and rebinding checks), supports
  two-signal ephemeral Tier 3 attestation (`Auto-Approved-Ephemeral`), removes
  legacy bypasses, keeps explicit `--gate-absent` (`GateAbsent`) audited, and
  provides the interactive mandate wizard plus signed dynamic amendments.
- Sprint 2: S2-1 through S2-5 are complete (PR #27–#31, S2-5 at `105a67c`),
  with closure in PR #32 (`e958c27`), and shipped to `main` in the S3 promotion.
  The runtime includes atomic risk budgets, bounded baseline calibration with
  deterministic fallback, the versioned DetectionScore and adaptive rate
  reduction, the branch-scoped circuit breaker with 80%/100% suspension and
  recovery probes, and planner v1 with deterministic budget/detection costs,
  confidence and capability filters, alternatives, rationale, and a budget-safe
  degraded fallback.
- Sprint 3: S3-1 through S3-5 are complete (PR #33–#38, S3-5 at `de08f9b`) and
  closure was merged into `feat/pentx-autonomy` via PR #39 (`399d35e`,
  2026-12-21). CodeQL hardening followed in PR #41 (`83dae0e`, 818 tests green)
  and the `main` sync in PR #42 (`88cacd0`, same tree as `main`). The promotion
  squash PR #40 put `main` at `d08bfbd` under tag `pentx-autonomy-s3`. The
  runtime includes authoritative destruction profiles, signed HMAC windows with
  atomic single-use consumption, destructive batches with per-action
  authorization and local suspension, verified compensation with
  `Compensation-Failed` handling, extended typed branch suspension with explicit
  resume, and canonical action outcome reporting.
- Sprint 4a (AssetGraph): S4a-1 through S4a-3 were merged into
  `feat/pentx-autonomy` via PR #44 and #45 (`545935f`, 2026-12-22). The runtime
  includes the event-sourced AssetGraph model, hash-chained graph events,
  SQLite snapshots with fail-closed replay/loader, discovery/scan/vuln ingestion,
  multi-level correlation, and mission/report graph lifecycle. S4a-4 adds the
  versioned noisy-OR confidence model (source/artifact deduplication, family cap,
  freshness decay, conflict penalty, fail-closed invalid signals, and
  `min_confidence` thresholds), graph persistence/idempotency, policy
  reconciliation, stale-fact refresh, and evidence/dependent invalidation; it
  was merged via PR #46 (`fb3f1e0`). S4a-5 adds the reproducible 10k/50k graph
  benchmark (`benchmark_graph.py`), ADR-0012 performance budgets, bounded
  planner cost caches, explicit degraded-mode metadata/notices, and secret-free
  atomic graph exports; it was merged via PR #47 (`1816fba`, branch
  `feat/s4a-5-graph-benchmark` at `3d099cf`), closing Sprint 4a.
- Sprint 4b (dynamic cost and planner): S4b-1 through S4b-5 were merged into
  `feat/pentx-autonomy` via PR #48–#52 (S4b-5 at `7f0b983`, 1027 tests, 88.8%
  coverage, CI green on Python 3.11–3.14, quality and CodeQL), closing Sprint 4b.
  The runtime includes dynamic cost evaluation, goal selectors, deterministic
  alternatives, and a visible budget-safe greedy fallback with rationale v1.1.
- `main` carries S0, S3, and S5 under tags `pentx-autonomy-s0`,
  `pentx-autonomy-s3`, and `pentx-autonomy-s5`; Sprints 4a and 4b were not
  `main` promotion gates. C4 (`pentx command`) and D4 were subsequently merged
  into `main` via PR #63 (`44c34cb`) and PR #64 (`1819bca`).
- Sprint 5 (business impact and UX) tasks are complete. S5-1 adds local versioned
  cost models and deterministic read-only business-impact resolution
  (`business_impact.py`, `config/cost_models.json`) plus optional planner
  weighting and a validated `impact_weighting` trace in rationale v1.2; it is
  merged into `feat/s5-business-ux` via PR #54 (`15c7347`). S5-2 adds the
  one-page A4 print-ready `exec-summary.html` with a Markdown mirror, optional
  mission context (scope/authorization/mandate/outcomes/budget/confidence/
  degradation/coverage), escaped/redacted rendering, and evidence-safe status
  downgrade; it is merged into `feat/s5-business-ux` via PR #55 (`f2bb154`).
  S5-3 adds the read-only observation service, `pentx observe` CLI, and
  authenticated local loopback dashboard; it is merged via PR #56 (`c351543`).
  S5-4 (canonical autonomy modes, hash-bound operator transitions, durable
  notifications, and gate/mission/observation/CLI integration) was merged into
  `feat/s5-business-ux` via PR #57 (`ba21b61`) after green CI; S5-5
  (documentation honesty and release) is `done` and merged into
  `feat/s5-business-ux` via PR #58 (`eacdaf8`). C1–C3 are merged into
  `feat/s5-business-ux` and included in S5: C1 via PR #59 (`206ee69`), C2 via
  PR #60 (`ca83cc1`), and C3 via PR #61 (`63fd5af`). S5 including C1–C3 is
  promoted to `main` via PR
  [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62) (`66a2416`,
  tag `pentx-autonomy-s5`); the S5 release does not include `pentx command`.
  C4 (`pentx command`) is merged into `main` via PR #63 (`44c34cb`); D4
  (benchmark stability and graph snapshot performance) is merged via PR #64
  (`1819bca`). D6 (documentation drift guardrail) is merged via PR #65
  (`c8c7869`) and adds automated checks in
  `scripts/tests/test_docs_consistency.py` and the PR template. D1a
  (compensation runner) is merged via PR #66 (`517f34b`) and D1b (controller
  wiring, simulation `noop` subprocess, traces and tests) via PR #67
  (`9f55d68`), D1 closeout via PR #68 (`006f83b`) (ADR-0014), and D2a
  (ADR-0015, docs-only) via PR #69 (`7746dad`). D2b-1 (config, ledger, snapshot
  v2/migration, graph compaction) is merged via PR #70 (`3e5eba3`); D2b-2 (ops
  rotation, evidence pruning, `pentx storage` CLI) is merged via PR #71
  (`4136d0a`), completing D2 (D2c deferred). D3 is validated and split into
  D3a–D3d: D3a is merged via PR #73 (`ad35433`, docs-only audit/contract in
  [`dev/legacy-wrapper-harness.md`](dev/legacy-wrapper-harness.md)); D3b
  (hermetic harness and baseline in
  [`dev/d3b-coverage-baseline.md`](dev/d3b-coverage-baseline.md)) is merged via
  PR #74 (`239320e`); D3c (dedicated coverage job/report in
  [`dev/d3c-coverage-report.md`](dev/d3c-coverage-report.md)) is merged via PR
  #75 (`ba699e2`), with progressive reintegration in separate changes
  (`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py` merged
  via PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`, `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review); D3d (opt-in
  loopback lab/smoke/soak and manual
  authorized-target runbook in
  [`dev/d3d-validation-runbook.md`](dev/d3d-validation-runbook.md)) is merged
  via PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge). Four
  pre-existing D3b defects are fixed by PR #77 (`4a93593`, raw HTTP,
  `--skip-nuclei`, opt-in `--offline`/`--loopback-only` network isolation),
  PR #79 (`3a41b15`, gate profile before runtime profile), PR #80 (`78c80e8`,
  nmap XML `portid`), and PR #81 (`b865414`, guarded BeautifulSoup import with
  CSRF protection); PR #78 (`4ef177e`) adds opt-in quasi-real loopback
  validation (`scripts/quasi_real_validation.py --opt-in` or
  `PENTX_QUASI_REAL_OPT_IN=1`) with internal loopback guard and redacted JSON
  report, while `--loopback-only` remains the separate `pentx.py`
  network-isolation mode from PR #77. D3b and D3d are closed; D3c is closed
  with all seven legacy modules reintegrated, and the final `phase_vuln.py`
  change is pending review. D4 is merged via PR #64 (`1819bca`) and is not a
  proposal; D5 and E1–E4 are proposals to validate only, not committed work.
  `main` is at `f3bdc93` (updated 2026-12-28).

## Who should read what

- **Operator**: start with [`plan/README.md`](plan/README.md), then
  [`VISION.md`](VISION.md), [`GLOSSARY.md`](GLOSSARY.md), and the runbooks in
  [`ops/`](ops/).
- **Developer**: read [`dev/contributing.md`](dev/contributing.md),
  [`dev/coding-standards.md`](dev/coding-standards.md),
  [`dev/testing.md`](dev/testing.md),
  [`dev/legacy-wrapper-harness.md`](dev/legacy-wrapper-harness.md), and the
  ADRs relevant to the module.
- **Security reviewer**: read [`design/threat-model.md`](design/threat-model.md),
  [`dev/security-review.md`](dev/security-review.md), and ADR-0001, ADR-0002,
  ADR-0004, ADR-0010, ADR-0011.

## How to propose a change

1. Open an issue describing the problem and the affected ADRs.
2. For a decision change, add a new ADR using
   [`adr/template.md`](adr/template.md); do not rewrite an accepted decision in
   place.
3. Update the design document and the sprint plan/backlog.
4. Add tests that demonstrate the new behavior and the relevant safety
   invariant.
5. Use the PR template and request review from the security-sensitive module
   owners listed in `.github/CODEOWNERS`.

## Documentation conventions

- ADRs use MADR and include explicit **Positive**, **Negative**, and **Risks**
  consequences.
- Design documents describe interfaces and invariants, not marketing claims.
- The French `plan/` documents are the operator-facing source for status and
  decisions; they link to the English ADRs rather than duplicating them.
- Mermaid is the source format for diagrams. Do not commit binary diagrams.
- JSON examples must validate against the schemas in `schemas/`.
- Use relative links so the documentation works offline and in GitHub.

## Decision summary

The accepted decisions are indexed in [`adr/README.md`](adr/README.md). The
program's central rule is:

> **Mandate + Risk Budget + Delta.** Every action must fit a signed mandate,
> consume an explicit risk budget, and be justified by an observed change in
> the asset graph. The operator keeps strategic control; the agent keeps
> tactical autonomy within those bounds.
