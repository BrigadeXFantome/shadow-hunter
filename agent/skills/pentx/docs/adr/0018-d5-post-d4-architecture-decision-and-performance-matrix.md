# ADR-0018 — D5 post-D4 architecture framework, decision and performance matrix

- **Status:** Accepted
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Post-D4 proposals E1–E4 were recorded as uncommitted concepts inspired by
`artex-phantom` without importing AGPL code. They were intentionally not part
of S5 or of the current runtime, which remains single-agent and single-branch.
Without an explicit architecture and performance gate, these proposals could be
implemented piecemeal with inconsistent authority, scope, evidence, audit,
storage, or performance assumptions.

D5 must provide that gate without writing runtime code. It must decide which
proposals may proceed, which ADRs are required, which risks from R-22 through
R-28 they address, and which performance measurements must accompany any later
implementation. D2c (generalization of other audit chains) remains deferred and
is outside D5.

## Decision drivers

- Keep mandate, scope, risk budget, gate, approvals, evidence, and integrity
  checks unchanged and fail-closed.
- Keep ADR-0012 performance budgets unchanged and require before/after
  measurements for critical paths.
- Give each security boundary its own proposed ADR before any implementation.
- Reuse ADR-0013 runtime contracts and ADR-0011/0015/0017 storage and audit
  guarantees instead of introducing ambient identity or parallel ledgers.
- Preserve operator control, auditability, and the current single-agent,
  single-branch runtime until a separate implementation is explicitly accepted.
- Keep D5 docs-only: no runtime code, no new dependency, and no AGPL import.
- Keep D2c deferred: D5 does not generalize audit-chain rotation.

## Considered options

1. **Implement E1–E4 directly from the backlog notes.** Fast, but bypasses
   architecture review, performance gates, and explicit ADR acceptance for
   critical security boundaries. Rejected.
2. **Defer every proposal without drafting binding decisions.** Safe but leaves
   requirements ambiguous and lets future work reopen the same design debates.
   Rejected.
3. **Adopt a docs-only D5 framework with a decision/performance matrix and
   separate proposed ADRs for E2a, E2b, E3a, E3b, E1, and E4.** Chosen. Each
   security boundary has a reviewable target, but none is authorized for
   implementation by this ADR alone.

## Decision outcome

Adopt this docs-only D5 framework and make the following matrix the entry gate
for E1–E4. ADR-0019 through ADR-0024 are **Proposed** decisions: ADR-0018 does
not authorize their implementation. Each requires its own acceptance and a
separate, explicitly validated implementation lot.

### Decision and performance matrix

| Item | D5 verdict | Target ADR | Dependencies | Risks (R-22–R-28) | ADR-0012 budget status and required measurements |
|---|---|---|---|---|---|
| **E2a — versioned evolving scope and `scope.propose`** | **GO — highest priority** | ADR-0019 (`Proposed`) | ADR-0001, ADR-0002, ADR-0003, ADR-0013, ADR-0015, ADR-0017 | R-22 | Proposal and approval work MUST stay off the active gate hot path. The no-network gate decision remains CI p95 < 20 ms. Scope-version lookup/cache MUST be bounded and invalidated by mandate/policy/scope changes. Measure proposal validation, transition latency, and gate impact before/after if the gate path changes. |
| **E2b — mandatory traffic proxy and replayable evidence** | **GO conditional after E2a** | ADR-0020 (`Proposed`) | ADR-0002, ADR-0003, ADR-0010, ADR-0015, ADR-0017, ADR-0019 | R-23 | Fix a dedicated proxy overhead budget in ADR-0020 and measure loopback p95 overhead and buffering before/after. It MUST NOT relax the 750 ms CI / 1,000 ms Termux graph load+plan budgets, the 100 ms planner-decision budget, or the 20 ms gate budget. Buffering, evidence, and logs MUST be bounded. Proxy unavailable, missing policy, or bypass MUST fail closed. |
| **E3a — sandboxed shell/Kali execution contract** | **GO conditional; implementation gated on container runtime and security review** | ADR-0021 (`Proposed`) | ADR-0004, ADR-0010, ADR-0013, ADR-0014, ADR-0018, ADR-0020 | R-24, R-28 | Fix CPU, memory, time, filesystem, and network limits in ADR-0021; report sandbox startup/execution latency and resource ceilings before/after. Do not change baseline budgets. Container runtime unavailable MUST deny execution with no host-shell fallback. Tests use loopback/offline fixtures only. |
| **E3b — two-stage dynamic tools/skills/MCP (`tool.propose`)** | **GO conditional after E3a and E2b** | ADR-0022 (`Proposed`) | ADR-0013, ADR-0015, ADR-0017, ADR-0018, ADR-0020, ADR-0021 | R-25 | Prototyping stays inside the sandbox; static analysis, validation, and approval are offline/operator paths, not hot paths. Promotion MUST not change graph, planner, or gate budgets. Bound artifact size, analysis time, and audit records; report measurements in the implementation PR. |
| **E1 — persistent event-driven planner** | **GO for study/ADR; implementation only in a separate lot after D5** | ADR-0023 (`Proposed`) | ADR-0003, ADR-0006, ADR-0011, ADR-0012, ADR-0015, ADR-0017; D1 and D2b-2 complete | R-26 | Keep planner decision CI p95 < 100 ms and graph load+plan budgets unchanged. Bound persisted event/state size, depth, and count; measure write/load/replay p95 and memory before/after. Retention MUST use ADR-0015 configuration, not hard-coded thresholds. Corruption MUST fail closed. |
| **E4 — bounded hierarchical orchestration** | **DEFER implementation; ADR study only, after E1** | ADR-0024 (`Proposed`) | ADR-0003, ADR-0004, ADR-0011, ADR-0013, ADR-0015, ADR-0018, ADR-0023 | R-26 (plus R-18 branch isolation) | Fix explicit fan-out, depth, concurrency, timeout, lease, and budget limits in ADR-0024. Planner and gate budgets MUST remain unchanged. Measure orchestration overhead and maximum resource bounds before/after; every worker action remains gated and budgeted. No open-ended swarm. |

R-27 concerns C4 merge defects already corrected in `main` (PR #63) and is not a
D5 target; D5 MUST NOT reopen or weaken those mitigations.

### Binding entry gates

- ADR-0019 through ADR-0024 MUST remain `Proposed` until the operator and
  security reviewer explicitly accept each one. Accepting ADR-0018 alone MUST
  NOT authorize implementation of any E proposal.
- Every later implementation lot MUST reference its accepted target ADR, include
  the compliance tests listed there, and run the existing quality, security,
  coverage, and benchmark checks on Python 3.11–3.14.
- Changes to a critical path MUST include before/after measurements in the PR.
  ADR-0012 budgets remain unchanged; any failure or excess MUST use the visible
  `degraded` behavior already defined in ADR-0012 and MUST NOT bypass mandate,
  scope, budget, evidence, or approval checks.
- New state, caches, journals, and evidence produced by an implementation MUST
  be bounded and configurable through the existing ADR-0015 contract where
  applicable; no parallel generic audit-chain rotation is authorized by D5.
- All E1–E4 implementations MUST reuse ADR-0013 contracts (`ActorRef`,
  `ExecutionContext`, `BranchLease`, `KnowledgeRef`) and explicit mission,
  branch, actor, and request correlation. No ambient identity or implicit
  authority is permitted.
- **D2c remains deferred.** D5 MUST NOT implement or generalize rotation of
  other audit chains; `mission/retention.jsonl` (ADR-0015) and
  `evidence_audit.jsonl` (ADR-0017) remain unchanged.
- D5 MUST NOT import AGPL code, add runtime dependencies, or change the current
  single-agent/single-branch runtime. `--swarm` and `--obscura` remain
  unavailable and rejected until an accepted implementation lot changes them.
- Every E proposal MUST fail closed when its prerequisite, correlation, policy,
  runtime, or integrity check is missing, stale, ambiguous, or unavailable.

## Consequences

### Positive

- E1–E4 have explicit owners, dependencies, risk mappings, and performance
  gates before any security-sensitive code is written.
- The performance and safety invariants of ADR-0012 and the existing runtime
  remain unchanged and measurable.
- Each security boundary can be reviewed as its own proposed ADR without
  committing the repository to implementation.
- D5 remains docs-only and keeps D2c explicitly deferred.

### Negative

- Six additional proposed ADRs and summaries must be reviewed before any E
  implementation begins.
- Future implementation PRs must carry benchmark evidence and map to an accepted
  ADR, adding review overhead.
- Some proposals (especially E3a and E4) are intentionally conditional or
  deferred, so no immediate capability is delivered by D5.

### Risks

- **Proposals treated as implementation authorization.** Detected by checking
  ADR status and implementation references; mitigation: ADR-0018 explicitly
  requires separate acceptance and a separate lot.
- **Performance budgets silently relaxed.** Detected by ADR-0012 tests and PR
  benchmark evidence; mitigation: unchanged budgets and before/after numbers.
- **Parallel audit or scope authority introduced.** Detected by architecture
  review and compliance tests; mitigation: reuse ADR-0013/0015/0017 contracts
  and keep D2c deferred.
- **Accidental AGPL or dependency contamination.** Detected by dependency and
  provenance review; mitigation: docs-only D5 and explicit no-AGPL/no-new-
  dependency gate.

## Security and operational impact

- **Threat model impact:** D5 establishes trust-boundary requirements for
  evolving scope, network egress, sandboxed execution, dynamic tools, durable
  planning, and bounded orchestration without adding runtime attack surface.
- **Failure mode and fail-closed behavior:** missing, stale, ambiguous,
  unapproved, or unavailable prerequisites for any E proposal deny active
  execution rather than degrading silently. Existing safety invariants remain
  in force.
- **Operator-visible changes:** none in runtime behavior. Operators gain
  reviewable ADR decisions and explicit go/conditional/deferred gates.
- **Migration and rollback:** no runtime or data migration. Reverting D5 reverts
  documentation only; accepted or proposed ADR decisions are changed only by a
  new superseding ADR, not by editing history.

## Compliance tests

- `scripts/tests/test_docs_consistency.py`: verify ADR-0018 through ADR-0024
  exist, are indexed, have French summaries, use the expected Accepted/Proposed
  statuses, reference the E target ADRs, mention R-22 through R-28 and the
  deferred D2c status, and preserve the documented ADR-0012 budgets.
- Future implementation compliance: each target ADR (ADR-0019 through ADR-0024)
  defines its own invariant tests and benchmark evidence; none is required by
  this docs-only ADR.

## Links

- Related ADRs: [ADR-0001](0001-mandate-and-authorization.md),
  [ADR-0002](0002-scope-resolver-dns-pinning.md),
  [ADR-0003](0003-risk-budget-and-adaptive-noise.md),
  [ADR-0004](0004-destruction-tiers-and-branch-suspension.md),
  [ADR-0006](0006-dynamic-cost-and-planner.md),
  [ADR-0010](0010-evidence-integrity-and-reporting.md),
  [ADR-0011](0011-storage-persistence-and-recovery.md),
  [ADR-0012](0012-performance-and-benchmark-policy.md),
  [ADR-0013](0013-runtime-contracts.md),
  [ADR-0014](0014-compensation-runner-isolation.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0017](0017-findings-schema-v3-engagement-mode-and-evidence-audit.md),
  [ADR-0019](0019-versioned-evolving-scope-and-scope-propose.md),
  [ADR-0020](0020-mandatory-traffic-proxy-and-replayable-evidence.md),
  [ADR-0021](0021-sandboxed-shell-kali-execution-contract.md),
  [ADR-0022](0022-two-stage-dynamic-tools-skills-mcp-promotion.md),
  [ADR-0023](0023-persistent-event-driven-planner.md),
  [ADR-0024](0024-bounded-hierarchical-orchestration.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md),
  [threat model](../design/threat-model.md),
  [testing](../dev/testing.md)
- Plan: [status](../plan/status.md), [backlog](../plan/backlog.md),
  [acceptance criteria](../plan/acceptance-criteria.md),
  [risks](../plan/risks.md),
  [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0018](../plan/adr-0018-summary.md)
