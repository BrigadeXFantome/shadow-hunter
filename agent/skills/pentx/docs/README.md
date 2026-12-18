# Pentx Autonomy Documentation

Status: **Sprint 1 implemented on sprint branches — S0 gate merged to `main` (tag `pentx-autonomy-s0`); S1-1 through S1-5 implemented, S1-5 awaiting review/merge.**

This directory defines the target architecture, safety doctrine, delivery plan,
and engineering rules for the Pentx Autonomy program. It is the normative
reference for the changes delivered on `feat/pentx-autonomy`.

> **Safety notice.** Pentx is intended only for targets for which the operator
> has explicit written authorization. The target design is fail-closed: scope,
> mandate, budget, and evidence checks must deny rather than silently continue.
> The current implementation does not yet satisfy the full target (S2-S5 remain).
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
- Sprint 1: S1-1 through S1-4 are merged on `feat/s1-scope-mandate`; S1-5 is
  implemented on `feat/s1-gate-cli-integration` and awaiting review. S1-1 added
  canonical HMAC-SHA256 mandate verification and the local
  `~/.pentx/mandate.key` CLI (`pentx mandate init`). S1-2 added the versioned
  hash-chained approval ledger v2 (`issued_at`, `decision`, `use_limit`,
  `used_count`, `revoked_at`) with strict v1 refusal and explicit validated
  migration. S1-3 added the complete `ScopeResolver` (per-root modes, IDNA
  2008, IPv4/IPv6/CIDR, CNAME/CDN vhost, exclusions, DNS pinning and rebinding
  checks) with `scope_context`, `run_context`, and `risk_gate` integration.
  S1-4 added the `ephemeral_attestation.py` module: Tier 3 requires both a
  signed-mandate `ephemeral: true` root and a machine label/tag, DNS TXT
  record, or HTTP header bound to the mandate nonce and TTL; valid attestations
  record `Auto-Approved-Ephemeral`. S1-5 enforces the mandate at every gate and
  in the mission/CLI, removes legacy bypasses, adds explicit `--gate-absent`
  (`GateAbsent`), adds the interactive mandate wizard (`pentx mandate create
  --interactive`/`--answers-file`), and adds signed dynamic amendments
  (operator approval in Co-Pilot; bounded auto-approval in Auto-Pilot).
- `main` contains the S0 milestone; S1 is not merged to `main`.
- The runtime now enforces fail-closed scope, blocking approval expiry/replay
  and ledger integrity, authenticated loopback approval API, content-addressed
  evidence, hard-deny refusal before human authorization or legacy overrides,
  signed mandate verification at every gate/mission/CLI decision, explicit
  audited absence mode, and dynamic signed mandate amendments. Ephemeral Tier 3
  attestation is enforced by the scope resolver. Dynamic risk budget, signed
  destruction windows, AssetGraph, dynamic cost, and full business/UX reporting
  remain target work for Sprints 2–5.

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
