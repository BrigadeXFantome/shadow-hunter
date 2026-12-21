# Pentx Autonomy Documentation

Status: **Sprint 3 complete (S3-5 merged via PR #38, closure via PR #39, 2026-12-21) on `feat/pentx-autonomy` and promoted to `main` under tag `pentx-autonomy-s3`; S0 is tagged `pentx-autonomy-s0`.**

This directory defines the target architecture, safety doctrine, delivery plan,
and engineering rules for the Pentx Autonomy program. It is the normative
reference for the changes delivered on `feat/pentx-autonomy`.

> **Safety notice.** Pentx is intended only for targets for which the operator
> has explicit written authorization. The target design is fail-closed: scope,
> mandate, budget, and evidence checks must deny rather than silently continue.
> The current implementation delivers the S0–S3 safety and destruction layers
> but does not yet satisfy the full target (S4a–S5 remain).
> See [`VISION.md`](VISION.md) and the accepted ADRs.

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
| [`dev/`](dev/) | Contribution workflow, coding standards, testing, security review, release | English |
| [`schemas/`](schemas/) | JSON Schemas for mandates, graph events, budgets, action profiles, business context, cost models | JSON Schema |
| [`diagrams/`](diagrams/) | Mermaid source diagrams | Mermaid |

## Current program status

- Phase 0: documentation bootstrap merged into `feat/pentx-autonomy` via PR #7.
- Sprint 0: S0-1 through S0-8 and S0-T are complete (gate merged via PR #19);
  the milestone was merged into `main` via PR #20 with tag `pentx-autonomy-s0`.
- Sprint 1: S1-1 through S1-5 are merged into `feat/pentx-autonomy`. The
  runtime verifies a signed HMAC-SHA256 mandate at every gate/mission/CLI
  decision, enforces the versioned hash-chained approval ledger v2 with strict
  v1 refusal and explicit validated migration, resolves the complete fail-closed
  scope (per-root modes, IDNA 2008, IPv4/IPv6/CIDR, CNAME/CDN vhost,
  exclusions, DNS pinning and rebinding checks), supports two-signal ephemeral
  Tier 3 attestation (`Auto-Approved-Ephemeral`), removes legacy bypasses,
  keeps explicit `--gate-absent` (`GateAbsent`) audited, and provides the
  interactive mandate wizard plus signed dynamic amendments.
- Sprint 2: S2-1 through S2-5 are complete and merged into
  `feat/pentx-autonomy` (S2-5 via PR #31, commit `105a67c`). The runtime now
  includes atomic risk budgets, bounded baseline calibration with deterministic
  fallback, the versioned DetectionScore and adaptive rate reduction, the
  branch-scoped circuit breaker with 80%/100% suspension and recovery probes,
  and planner v1 with deterministic budget/detection costs, confidence and
  capability filters, alternatives, rationale, and a budget-safe degraded
  fallback.
- Sprint 3: S3-1 through S3-5 and the closure package are complete on
  `feat/pentx-autonomy` (S3-5 via PR #38, closure via PR #39, 2026-12-21). The
  runtime now includes authoritative destruction profiles, signed HMAC windows
  with atomic single-use consumption, destructive batches with per-action
  authorization and local suspension, verified compensation with
  `Compensation-Failed` handling, extended typed branch suspension with explicit
  resume, and canonical action outcome reporting. The S3 milestone is promoted
  to `main` under tag `pentx-autonomy-s3`.
- `main` carries the S0 and S3 milestones (tags `pentx-autonomy-s0` and
  `pentx-autonomy-s3`); the next promotion gate is S5.
- AssetGraph, dynamic cost, and full business/UX reporting remain target work
  for Sprints 4a–5.

## Who should read what

- **Operator**: start with [`plan/README.md`](plan/README.md), then
  [`VISION.md`](VISION.md), [`GLOSSARY.md`](GLOSSARY.md), and the runbooks in
  [`ops/`](ops/).
- **Developer**: read [`dev/contributing.md`](dev/contributing.md),
  [`dev/coding-standards.md`](dev/coding-standards.md),
  [`dev/testing.md`](dev/testing.md), and the ADRs relevant to the module.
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
