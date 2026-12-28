# Vision — Pentx Autonomy

## Purpose

Pentx is an autonomous, auditable offensive-security agent for authorized
security assessments. It discovers an attack surface, builds a dynamic model of
the target, selects the next action with the lowest expected resistance, executes
only within a signed mandate and risk budget, and produces evidence-backed
findings with business context.

The program replaces the current "plan approval authorizes everything" model with
a **Mandate + Risk Budget + Delta** doctrine:

- **Mandate** — a signed, scoped authorization envelope with explicit limits.
- **Risk Budget** — a dynamic allowance for noise, detection, and destructive
  potential, calibrated from observed target resistance.
- **Delta** — every action must be justified by a change in the asset graph
  (new asset, new evidence, new uncertainty, or a new goal-relevant path).

## Why this program exists

The current implementation has strong ambition but unsafe foundations:

- Scope checks can silently allow out-of-scope targets.
- Approval expiry, replay, and ledger integrity are treated as advisory.
- The loopback approval API is unauthenticated.
- Destructive tiers can be authorized by a broad plan approval.
- Several "exploitation" steps are placeholders, yet reports can claim success.
- The planner is a fixed sequence, not a risk-aware decision engine.
- Shell execution and report rendering do not consistently prevent injection or
  secret leakage.

These are not feature gaps; they are trust gaps. The program fixes the
foundations before adding more autonomy.

## Product principles

1. **Authorization precedes action.** No action without a valid mandate and a
   gate decision. Ambiguity means deny or suspend, never continue.
2. **Fail-closed.** Corrupt ledgers, unresolvable scope, missing attestations,
   stale gate caches, and missing evidence deny the action.
3. **Least privilege and least resistance.** Prefer the smallest action that
   answers the question; stop when marginal value is below marginal risk.
4. **Reversibility first.** Tier 0–2 actions are preferred. Tier 3 is exceptional
   and requires two independent signals or a signed window plus compensation.
5. **Evidence only.** A finding is `Confirmed` only when a replayable artifact
   exists. Simulated, denied, suspended, and compensated actions are reported as
   such.
6. **Operator strategic control.** Co-Pilot is the default: the agent executes
   tactically and suspends on strategic shifts, scope extension, tier increase,
   or budget exhaustion. Auto-Pilot is opt-in and still bounded by the mandate.
7. **Transparent uncertainty.** Confidence and business impact are explicit,
   sourced, and ranged. The system never fabricates precision.
8. **Auditable by construction.** Every decision and action is journaled,
   hash-chained, and replayable. Secrets never enter the graph, journal, or
   report.
9. **Termux-first performance.** The agent must remain usable on ARM/Termux with
   bounded memory and graphe operations.
10. **Honest documentation.** README and SKILL claims must match implemented,
    tested behavior. Aspirational features are labeled as planned.

## In scope

- Authorized web, API, and infrastructure assessments with explicit scope roots.
- Dynamic asset discovery, enrichment, correlation, and confidence tracking.
- Risk-aware planning with dynamic cost and goal selectors.
- Ephemeral lab targets with machine or network attestation.
- Evidence-backed reporting with operator-provided or model-based business
  context.
- Co-Pilot and opt-in Auto-Pilot operation under a signed mandate.

## Out of scope

- Unauthorized testing, scope expansion without authorization, or stealth for
  evasion.
- Persistence, data exfiltration, or destructive actions outside an ephemeral
  target or a signed window.
- Bypassing legal authorization, approval gates, or the operator's deny/revoke.
- Guaranteed exploitation success or vulnerability discovery.
- Storing credentials, secrets, or personal data in the asset graph or reports.
- Replacing human accountability for the engagement.

## Success criteria

The program is successful when all of the following are true:

- Sprint 0 safety invariants are enforced and tested: scope, mandate, ledger,
  budget, evidence, secrets, and API authentication.
- Tier 3 actions cannot execute without two independent signals or a signed
  window, and every Tier 3 action has a compensation plan.
- The asset graph supports 10k nodes / 50k edges with CI p95 under 750 ms and
  Termux p95 under 1,000 ms, with a logged degraded fallback.
- The planner uses dynamic cost and produces alternatives and rationale; it is
  not a fixed five-action sequence.
- Reports contain only evidence-backed confirmations, explicit labels, and
  redacted secrets; the executive summary is print-ready.
- Co-Pilot is the default; Auto-Pilot is opt-in and visibly bounded.
- The operator can inspect status, budget, confidence, and pending decisions in
  real time.
- The documentation, ADRs, tests, and code agree.

## Current status

This is the target vision, not a description of the completed runtime. As of
2026-12-28, Phase 0, Sprints 0–5, C1–C4, D1, D2, D4, and D6 are complete; D3a–D3d are merged, with D3b/D3d closed and D3c progressive reintegration complete (`owscan_wrapper.py` merged PR #83, `tool_manager.py` merged PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`, `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review): S0, S3, and S5
(including C1–C3) are promoted to `main` under tags `pentx-autonomy-s0`,
`pentx-autonomy-s3`, and `pentx-autonomy-s5`; S1/S2 shipped in S3, and S4a/S4b
were delivered on the programme branch. C4 (`pentx command`) is merged into
`main` via PR #63 (`44c34cb`), adding the operator CLI over the closed command
service and durable branch leases without dynamic loading or extra authority.
D4 (benchmark stability and graph snapshot performance) is merged into `main`
via PR #64 (`1819bca`): 20 measured samples / 2 warm-ups by default, CI JSON
assertions, and validation-preserving snapshot fast paths. D6 (documentation
drift guardrail) is merged via PR #65 (`c8c7869`) and adds automated
link/ADR/claim checks and the PR-template checklist. D1 (compensation runner
and controller wiring, ADR-0014) is complete: D1a is merged via PR #66
(`517f34b`), D1b is merged via PR #67 (`9f55d68`), D1 closeout via PR #68
(`006f83b`), and D2a (retention/compaction and configuration contract,
ADR-0015, docs-only) via PR #69 (`7746dad`). D2b-1 (centralized fail-closed
`StorageRetentionConfig` with sources, ledger `mission/retention.jsonl`,
SQLite snapshot v2 with explicit migration/`.v1.bak`, and checkpointed graph
compaction with immutable archives) is merged into `main` via PR #70
(`3e5eba3`). D2b-2 (ops rotation, evidence pruning, `pentx storage
status|compact|prune` CLI) is merged into `main` via PR #71 (`4136d0a`, squash
of `0e72d13` + `1b400a3`; 1280 tests, 87.6% coverage, CI 7/7 green). D2 is
complete; D2c (generic rotation of other audit chains) is deferred. Planner
benchmark passes; graph benchmark remains pending clean-device confirmation
under thermal throttling. D3 is validated and split into D3a–D3d: D3a
(docs-only audit/contract in [`dev/legacy-wrapper-harness.md`](dev/legacy-wrapper-harness.md))
is merged via PR #73 (`ad35433`); D3b (hermetic harness and baseline in
[`dev/d3b-coverage-baseline.md`](dev/d3b-coverage-baseline.md)) is merged via
PR #74 (`239320e`); D3c (dedicated coverage job/report in
[`dev/d3c-coverage-report.md`](dev/d3c-coverage-report.md)) is merged via PR #75
(`ba699e2`), with progressive reintegration in separate changes
(`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py` merged
via PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`, `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review); D3d (opt-in loopback
lab/smoke/soak and manual
authorized-target runbook in
[`dev/d3d-validation-runbook.md`](dev/d3d-validation-runbook.md)) is merged
via PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge). Four pre-existing
D3b defects are fixed by PR #77 (`4a93593`, raw HTTP, `--skip-nuclei`, opt-in
`--offline`/`--loopback-only` network isolation), PR #79 (`3a41b15`, gate
profile before runtime profile), PR #80 (`78c80e8`, nmap XML `portid`), and
PR #81 (`b865414`, guarded BeautifulSoup import with CSRF protection); PR #78
(`4ef177e`) adds opt-in quasi-real loopback validation
(`scripts/quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`)
with an internal loopback guard and redacted JSON report, while
`--loopback-only` remains the separate `pentx.py` network-isolation mode from
PR #77. D3b and D3d are closed; D3c is closed with all seven legacy modules
reintegrated, and the final `phase_vuln.py` change is pending review. D4 is
merged via PR #64 (`1819bca`) and is not a proposal;
D5 and E1–E4 remain proposals only. `main` is at `f3bdc93` (updated
2026-12-28). See
[`plan/README.md`](plan/README.md) for the operator-facing status and
[`adr/README.md`](adr/README.md) for the accepted decisions.

## Non-negotiable invariants

- No active action against an out-of-scope target.
- No Tier 3 action without ephemeral attestation or a signed window.
- No `Confirmed` finding without a replayable artifact.
- No unauthenticated approval mutation.
- No secret in the graph, journal, logs, or report.
- No silent continuation after an integrity error.
- No scope expansion without an operator-visible event and the configured
  authorization path.
