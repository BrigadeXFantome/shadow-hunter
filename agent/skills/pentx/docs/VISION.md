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
2026-12-25, Phase 0 and Sprints 0–4b are complete and merged into
`feat/pentx-autonomy`; Sprint 5 tasks and C1–C3 are complete on `feat/s5-business-ux`;
only S0 and S3 are promoted to `main` under tags
`pentx-autonomy-s0` and `pentx-autonomy-s3` (S1 and S2 shipped in the S3
milestone). S4a (AssetGraph, confidence/invalidation, benchmark and privacy)
closed via PR #47 (`1816fba`); S4b (dynamic cost, goal selectors, alternatives,
and degraded planner fallback) closed via PR #52 (`7f0b983`); neither is a
`main` promotion gate. Sprint 5 tasks are complete: S5-1 (local versioned cost
models, deterministic read-only business-impact resolution, and optional planner
weighting with rationale v1.2) was merged into `feat/s5-business-ux` via PR #54
(`15c7347`); S5-2 (one-page A4 print-ready executive summary and Markdown mirror)
was merged via PR #55 (`f2bb154`). S5-3 (read-only observation service,
`pentx observe`, and authenticated local loopback dashboard) was merged via PR
#56 (`c351543`). S5-4 (canonical autonomy modes, hash-bound operator
transitions, durable notifications, and gate/mission/observation/CLI
integration) was merged into `feat/s5-business-ux` via PR #57 (`ba21b61`)
after green CI; S5-5 (documentation honesty and release) is `done` (merged into `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58), `eacdaf8`). C1–C3 were merged into `feat/s5-business-ux` and included in S5: C1 via PR #59 (`206ee69`), C2 via PR #60 (`ca83cc1`), and C3 via PR #61 (`63fd5af`) add shared runtime contracts, the closed command service with durable leases/audit, the immutable module registry, and immutable module bindings, without dynamic loading or extra authority. S5 including C1–C3 is promoted to `main` via PR [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62) (`66a2416`, tag `pentx-autonomy-s5`); the S5 release does not include `pentx command`. C4 (`pentx command`) is implemented on `feat/c4-command-cli`, rebased on `main` and pending review/merge. D1–D6 and E1–E4 remain proposals only. See [`plan/README.md`](plan/README.md) for the
operator-facing status and [`adr/README.md`](adr/README.md) for the accepted
decisions.

## Non-negotiable invariants

- No active action against an out-of-scope target.
- No Tier 3 action without ephemeral attestation or a signed window.
- No `Confirmed` finding without a replayable artifact.
- No unauthenticated approval mutation.
- No secret in the graph, journal, logs, or report.
- No silent continuation after an integrity error.
- No scope expansion without an operator-visible event and the configured
  authorization path.
