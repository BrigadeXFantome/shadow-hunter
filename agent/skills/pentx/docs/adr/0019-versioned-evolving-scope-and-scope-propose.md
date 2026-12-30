# ADR-0019 — Versioned evolving scope and `scope.propose`

- **Status:** Proposed
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current scope is fixed by the signed mandate, its amendments, and the scope
resolver policy. A mission can discover a legitimate target that was not in the
original allowlist, but allowing the agent to edit scope directly would let it
expand its own authority, bypass a denylist, or act before an operator has
reviewed the evidence for a new target.

ADR-0018 selects E2a as a conditionally authorized proposal with R-22 as its
primary risk. E2a needs a versioned, auditable way to submit scope proposals
without changing the gate's trust model or the current runtime. E2b (mandatory
traffic proxy) is covered separately by ADR-0020 and is not authorized here.

## Decision drivers

- Keep the LLM and tools unable to grant themselves new authority.
- Require evidence and justification for every proposed expansion.
- Preserve the signed mandate, signed amendments, denylist, and forbidden-zone
  precedence.
- Make every scope version immutable, deterministic, and attributable to an
  operator decision.
- Reject stale, ambiguous, concurrent, or unapproved proposals fail-closed.
- Keep proposal handling off the active gate path and keep the gate p95 < 20 ms.
- Reuse ADR-0013 correlation and ADR-0015/0017 storage and audit contracts; do
  not add a parallel audit-chain rotation mechanism (D2c remains deferred).

## Considered options

1. **Mutable in-place scope edited by the agent.** Rejected: self-expansion,
   no immutable history, and unsafe concurrent decisions.
2. **Only signed mandate amendments.** Safe, but too heavy for frequent target
   discoveries and leaves no structured proposal evidence workflow.
3. **Versioned immutable scope with operator-approved proposals.** Chosen:
   proposals carry proof, active versions are immutable, and any expansion needs
   asynchronous operator approval.
4. **Automatic scope learning from observations.** Rejected: observations are
   untrusted and can be poisoned by a target.

## Decision outcome

Implementations MUST provide an append-only scope proposal and version history.
Conceptual contracts (names may follow repository conventions):

- `ScopeProposal`: `proposal_id`, `mission_id`, `branch_id`, `request_id`,
  `actor` (`ActorRef`), requested target(s) in canonical scope form, protocol
  and port assumptions, justification, evidence/observation references,
  requested scope basis, `created_at`, and lifecycle status.
- `ScopeVersion`: monotonically increasing `version`, immutable canonical
  content, `content_hash`, parent version hash, `created_at`, source
  (`initial_mandate`, `operator_approval`, `rollback`), and provenance/audit
  references.
- `ScopeDecisionRecord`: operation (`propose`, `approve`, `reject`, `expire`,
  `withdraw`, `activate`, `rollback`), proposal/version identifiers and hashes,
  actor/operator identity, reason, timestamps, and result.

Requirements:

- The agent and tools MUST NOT mutate active scope directly. They may only submit
  `scope.propose`; acceptance returns a pending proposal and MUST NOT grant
  execution.
- A proposal MUST include at least one canonical target, a justification, and a
  verifiable proof/evidence reference (observation, graph fact, or equivalent
  content-addressed artifact). Missing, malformed, stale, mismatched, or
  unverifiable evidence is rejected fail-closed.
- Every active scope is an immutable `ScopeVersion`. The mission records the
  exact active version and hash; all gate decisions, grants, evidence, and audit
  records reference that version so replay uses the same scope.
- Auto-inclusion is permitted ONLY when the canonical target is already covered
  by the initial signed mandate and the policy explicitly allows automatic
  inclusion. Even then, the change MUST create a new immutable version with
  source `initial_mandate` and an audit record; it MUST NOT modify the initial
  signed mandate.
- Any target outside the initial signed mandate, any protocol/port expansion,
  and any ambiguous match requires asynchronous operator approval. The operator
  decision binds the exact proposal ID and requested version hash; approval of
  one proposal or version MUST NOT authorize another.
- A denylist entry or forbidden zone is always rejected fail-closed. Neither
  `scope.propose`, evidence, nor ordinary approval may override it. Changing the
  denylist/forbidden zone or the signed mandate requires an explicit signed
  mandate/policy change, not a scope proposal.
- Lifecycle transitions MUST be explicit and terminal states immutable:
  `pending -> approved | rejected | expired | withdrawn`. Only an `approved`
  proposal may activate a new version. Rejected, expired, withdrawn, unknown, or
  ambiguous proposals MUST never authorize execution.
- Activation MUST use compare-and-swap against the expected active version hash.
  If the active version changed, the approval is stale and MUST be rejected
  without mutation; the operator must re-approve against the current version.
  Concurrent approvals MUST NOT silently overwrite each other.
- Active-version selection and scope checks MUST be deterministic and MUST NOT
  perform network I/O. Missing, corrupt, ambiguous, or unparseable version state
  is `Integrity-Error`/fail-closed and stops active execution; no degraded mode
  may fall back to an older or broader scope.
- Rolling back to a previous scope MUST create a new immutable version that
  references the restored version and audit record; history MUST NOT be edited
  or deleted. Rollback MUST re-check the signed mandate and policy and MUST NOT
  resurrect expired mandate authority.
- Persistence MUST be crash-safe and verifiable under ADR-0011 and ADR-0015.
  Proposal history, transitions, and versions are bounded by the existing
  retention policy; no separate audit-chain rotation is introduced. Audit and
  evidence records MUST follow ADR-0017 and MUST NOT contain secrets, raw
  credentials, or raw target payloads.
- Proposal submission, validation, and operator approval are asynchronous and
  MUST remain off the active gate hot path. Scope-version lookup/cache in the
  gate MUST be bounded and invalidated on mandate, policy, scope, or mission
  changes.
- Approval is an authorization prerequisite, not an execution permission. Every
  subsequent action still passes the gate, mandate, scope resolver, risk
  budget, approvals, evidence, and destruction policy.

## Consequences

### Positive

- New targets can be proposed with evidence while the operator retains explicit
  authority over every expansion.
- Immutable versions make gate decisions reproducible and auditable.
- Denylists remain an unconditional fail-closed boundary.
- Proposal handling does not add network calls or unbounded work to the gate.

### Negative

- Operators must review proposals before expansions take effect.
- Immutable history adds storage records subject to ADR-0015 retention.
- Concurrent approvals and rollbacks require careful compare-and-swap logic.

### Risks

- **R-22 — unauthorized scope expansion or denylist bypass.** Mitigation:
  proposal-only entry, exact-hash approval, CAS activation, denylist rejection,
  fail-closed integrity errors, and rejection tests.
- **Stale approval applied to a newer scope.** Mitigation: compare-and-swap and
  hash binding; test concurrent/stale updates.
- **Evidence poisoning influences approval.** Mitigation: evidence is untrusted
  and canonicalized, operator sees its references, and approval remains manual
  for every expansion.
- **History growth or leakage.** Mitigation: bounded ADR-0015 storage and
  secret-free ADR-0017 audit records.

## Security and operational impact

- **Threat model impact:** adds a new untrusted input channel (`scope.propose`)
  and a new operator approval workflow. Both are proposal-only and cannot grant
  authority without deterministic validation and explicit operator approval.
- **Failure mode and fail-closed behavior:** missing/corrupt active scope,
  ambiguous target normalization, missing evidence, denied target, stale hash,
  mismatch with mandate/policy, or unavailable persistence denies execution and
  records an operator-visible error. No fallback to broad scope or auto-approval
  exists.
- **Operator-visible changes:** an asynchronous review queue for scope proposals
  showing exact canonical targets, evidence references, and scope-version diff.
- **Migration and rollback:** no current runtime behavior changes under this
  docs-only ADR. Enabling the feature in an implementation requires a versioned
  migration from the current mandate scope to immutable scope version 1 and
  preserves the current scope exactly.

## Compliance tests

- `scope.propose` never changes the active version and never grants execution;
  an approved proposal still passes all gate checks.
- Evidence/justification is mandatory; malformed, missing, stale, or mismatched
  evidence is rejected.
- Auto-inclusion succeeds only for targets already covered by the initial signed
  mandate and produces a new immutable version; any expansion requires operator
  approval.
- Denylist/forbidden-zone targets are rejected even with evidence or approval.
- Approval binds exact proposal/version hash; stale expected-version CAS
  conflicts, cross-proposal approval, expiration, withdrawal, and replay are
  rejected.
- Repeated target encoding variants (IPv4/IPv6/CIDR, IDNA, case, wildcards)
  canonicalize identically or are rejected as ambiguous.
- Crash/corruption tests prove append-only recovery, immutable history,
  rollback-as-new-version, and fail-closed behavior without reverting to a
  broader scope.
- Gate tests prove no network I/O, bounded cache lookup/invalidation, and
  no-network gate p95 < 20 ms; proposal/approval/transition latency and gate
  before/after measurements are reported in the implementation PR.
- Audit/evidence tests prove version linkage, no secrets/raw payloads, and
  ADR-0015 retention compliance.

## Links

- Related ADRs: [ADR-0001](0001-mandate-and-authorization.md),
  [ADR-0002](0002-scope-resolver-dns-pinning.md),
  [ADR-0003](0003-risk-budget-and-adaptive-noise.md),
  [ADR-0011](0011-storage-persistence-and-recovery.md),
  [ADR-0012](0012-performance-and-benchmark-policy.md),
  [ADR-0013](0013-runtime-contracts.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0017](0017-findings-schema-v3-engagement-mode-and-evidence-audit.md),
  [ADR-0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md),
  [ADR-0020](0020-mandatory-traffic-proxy-and-replayable-evidence.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md),
  [threat model](../design/threat-model.md),
  [testing](../dev/testing.md)
- Plan: [risks](../plan/risks.md) (R-22),
  [acceptance criteria](../plan/acceptance-criteria.md),
  [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0019](../plan/adr-0019-summary.md)
