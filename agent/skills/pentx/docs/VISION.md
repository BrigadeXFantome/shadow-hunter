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
2027-01-01, `main` is at `72cc4c5` (PR #99). Phase 0, Sprints 0–5, C1–C4, D1,
D2, D4, D6, D3a–D3d, Lots 1–3, Option A (`8bc510e`, PR #93), D5 (PR #94,
`ff11141`), E2a (PR #95, `773ad50`), E2b (PR #96, `9533a92`), E3a.0/E3a.1
(PR #97, `ef78b36`), E3a.2 (PR #98, `b4a6075`), and E3a.3 (PR #99, `72cc4c5`)
are complete and merged. D3c is closed with all seven legacy modules
reintegrated, including `phase_vuln.py` via PR #89 (`5f1df3d`), and Lots 1–3
merged via PR #90 (`1ccf40d`), PR #91 (`3775e23`), and PR #92 (`c349a54`).
D5 is docs-only: ADR-0018 is Accepted and ADR-0019–ADR-0025 remain Proposed.
E3a.2 delivers the strict rootless isolated container backend and E3a.3 the
checksum-pinned loopback proxy relay, preflight, and container CI; remote
execution remains deferred. ADR-0026 (display name `Projet-Shadow`, slug
`projet-shadow`, stable `pentx` runtime namespace) and ADR-0027 (modular
monorepo in place) are Accepted in the docs-only branch
`docs/align-projet-shadow-baseline`, pending validation. D2c is deferred; E3b,
E1, and E4 remain proposals only without implementation commitment. See
[`plan/status.md`](plan/status.md) for the single source of truth and
[`adr/README.md`](adr/README.md) for accepted decisions.

## Non-negotiable invariants

- No active action against an out-of-scope target.
- No Tier 3 action without ephemeral attestation or a signed window.
- No `Confirmed` finding without a replayable artifact.
- No unauthenticated approval mutation.
- No secret in the graph, journal, logs, or report.
- No silent continuation after an integrity error.
- No scope expansion without an operator-visible event and the configured
  authorization path.
