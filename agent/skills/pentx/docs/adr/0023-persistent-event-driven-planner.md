# ADR-0023 — Persistent event-driven planner state

- **Status:** Proposed — not implemented / deferred
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current planner computes plans from in-memory/runtime inputs and records
decision rationale and mission traces, but planning state itself is not a
durable event-sourced contract that can be deterministically replayed across
restarts. After a crash or process restart, reconstructing why a plan was chosen
or whether an action was already dispatched can depend on transient state.

ADR-0018 selects E1 for study and a separate implementation lot only after D5,
with D1 and D2b-2 complete and R-26 (state drift, incomplete recovery, duplicate
work) as its risk. E1 must not duplicate the AssetGraph event log (ADR-0005),
the WAL/action journal (ADR-0011), or create a parallel rotating audit chain
(D2c deferred). E4 (bounded hierarchical orchestration) is separate and depends
on E1.

## Decision drivers

- Make planning state and events durable, versioned, and deterministically
  replayable across restarts.
- Never let a replayed or stale plan bypass current mandate, scope, budget,
  risk, gate, approval, or evidence checks.
- Avoid duplicate action dispatch after crash; ambiguous dispatch fails closed.
- Reuse ADR-0005 event-sourcing concepts, ADR-0011 persistence, ADR-0013
  correlation, and ADR-0015 bounded retention/compaction.
- Bound state size, event count, snapshot size, and replay work; preserve
  ADR-0012 performance budgets (planner decision p95 < 100 ms; graph load+plan
  p95 < 750 ms CI / 1,000 ms Termux).
- Reject unknown schemas, corrupt logs, and stale writers without silent repair.
- Keep the replayed planner deterministic and testable; no external/random
  inputs during replay.

## Considered options

1. **Keep planning state in memory and rely on traces.** Rejected: cannot prove
   deterministic recovery or reconcile dispatch after crashes.
2. **Persist only a final plan snapshot per decision.** Rejected: loses event
   causality and makes drift/partial writes hard to verify.
3. **Event-sourced planner state with versioned snapshots, hash continuity, and
   deterministic offline replay.** Chosen, subject to separate implementation
   approval and performance proof.
4. **Persist planner state in the AssetGraph event stream without distinction.**
   Rejected: conflates target graph facts with planner decisions and complicates
   graph compaction/invalidation and audit boundaries.

## Decision outcome

An E1 implementation MUST provide a bounded, versioned planner state contract:

- **State and events.** Persist, per mission/branch/planner scope, immutable
  append-only planner events plus versioned snapshots. Records carry at least
  `schema_version`, planner version, policy/decision-model version and hash,
  `mission_id`, `branch_id`, actor/request/action correlation when applicable,
  monotonic sequence, timestamps, previous-record hash, canonical payload hash,
  and resulting state hash. Event types cover plan request/creation, pricing and
  invalidation, selection/rationale, action intent/outcome reconciliation,
  suspension/resume, compaction, and recovery markers; the exact closed schema is
  defined by the implementation ADR/PR but MUST preserve these semantics.
- **Input binding.** Each plan/state version MUST bind the mandate ID/hash, scope
  version/hash, policy version, risk-budget reservation state, graph snapshot/
  event sequence, and planner/cost-model versions used. A plan is valid for
  guidance only; before any action dispatch, the gate MUST re-evaluate current
  mandate, scope, budget, risk, policy, and approvals. A changed input
  invalidates stale plans and requires replanning; a persisted plan NEVER
  authorizes delayed execution.
- **Deterministic replay.** Given a verified snapshot and subsequent events with
  identical versions, clock/ID inputs as recorded, and provided graph/scope/
  budget facts, replay MUST reproduce the same plan/decision state hash.
  Replay MUST NOT read external networks, call tools, execute actions, mutate
  mission state, consult live mutable configuration, or regenerate unrecorded
  random IDs. Any missing dependency/version, mismatch, or nondeterminism is a
  typed fail-closed error.
- **Durability and dispatch ordering.** Plan-intent events required for an
  action MUST be durably written (following ADR-0011 durability rules) before
  that action is submitted to the gate/executor. Action journal records and
  gate decisions reference the planner state/event sequence. On recovery,
  reconcile planner intent with action journal/outcomes; already-completed
  actions are not re-dispatched, incomplete/ambiguous actions are marked
  interrupted/fail-closed and require the existing operator recovery path.
  Duplicate intent for the same correlation/idempotency key MUST be rejected or
  deduplicated, never dispatched twice.
- **Concurrency and leases.** Only one active writer may append to a mission/
  branch planner stream, using the existing `BranchLease`/epoch or an equivalent
  single-writer contract. Stale-epoch writers, concurrent forks, and conflicting
  sequence numbers MUST be rejected. Suspended branches cannot resume planning
  until operator recovery/gate checks permit it.
- **Integrity and failure.** Corrupt/truncated/reordered records, hash-chain
  mismatch, unknown or future schema version, invalid snapshot, or failed
  recovery verification is an `Integrity-Error`: active execution stops, the
  invalid plan is not used, and operator-visible read-only inspection is
  preserved. The system MUST NOT silently fall back to an unverified in-memory
  plan, auto-delete corrupt records, or infer a successful outcome.
- **Storage and retention.** Use ADR-0011 storage safety (atomic writes,
  permissions, locking, crash recovery) and ADR-0015 central configuration for
  snapshot/compaction/retention; no hard-coded thresholds or unbounded event/
  snapshot growth. Compaction creates verified checkpoints without deleting
  required active history or altering existing graph/evidence/audit semantics.
  D2c remains deferred: do not add generic audit-chain rotation or merge
  planner state into unrelated audit journals. Planner logs contain no secrets,
  raw tool output, or target payloads.
- **Boundaries.** E1 persists and replays planning; it does not introduce
  workers, hierarchical fan-out, swarms, dynamic tools, or proxy/sandbox
  behavior. Those remain E4 (ADR-0024) or other ADRs. Current single-agent,
  single-branch behavior and all existing safety modules remain unchanged until
  a separately approved implementation.

## Consequences

### Positive

- Planning decisions become reproducible and auditable across restarts.
- Crash recovery can distinguish completed, pending, and ambiguous actions
  without duplicating work.
- Stale authority cannot be carried forward in a persisted plan.
- Bounded snapshots/events and centralized retention prevent unbounded growth.

### Negative

- Adds durable write, fsync, snapshot, and replay costs to planning workflows.
- Requires careful versioning and deterministic handling of clocks, IDs, and
  cost inputs.
- Recovery and compaction failures become explicit blocking integrity errors.

### Risks

- **R-26 — state drift, incomplete recovery, or duplicate work.** Mitigation:
  deterministic replay, hash continuity, durable intent-before-dispatch,
  idempotency reconciliation, single-writer leases, fail-closed corruption.
- **Performance regression from persistence.** Mitigation: benchmark append/
  snapshot/replay alongside unchanged ADR-0012 targets; bound payloads/replay
  work; report before/after numbers.
- **Schema/version drift.** Mitigation: explicit schema/planner/policy versions,
  fail-closed unknown versions, explicit migration/backup rather than silent
  conversion.
- **Stale plan replayed after scope/mandate change.** Mitigation: bind versions/
  hashes and always re-run current gate checks before dispatch.
- **Storage growth or secret leakage.** Mitigation: ADR-0015 bounds/compaction,
  metadata-only records, secret scanning and ADR-0017 evidence rules.

## Security and operational impact

- **Threat model impact:** planner state becomes a durable authority-influencing
  record and target for tampering, rollback/replay, and disk exhaustion. It is
  verified before use and never itself grants permission.
- **Failure mode and fail-closed behavior:** corrupt/unverifiable state, unknown
  version, stale lease/epoch, write failure, dispatch ambiguity, or version
  mismatch stops active planning/execution and requires operator recovery;
  observation remains read-only; no ephemeral fallback or automatic repair.
- **Operator-visible changes:** planner event/snapshot status, replay/verification
  results, interrupted-action notices, integrity failures, storage usage, and
  recovery reporting.
- **Migration and rollback:** no runtime change under this docs-only ADR.
  Enabling E1 migrates by starting a new versioned planner state from validated
  current inputs with an explicit schema version; rollback disables persistence
  without converting unverified state into authority.

## Compliance tests

- Event append/snapshot persistence is durable, ordered, hash-linked, bounded,
  and crash-safe; write failure blocks dispatch and is operator-visible.
- Replay from snapshot + events reproduces identical plans/state hashes with
  fixed clock/IDs/fixtures; replay performs no network, no tool execution, no
  state mutation, and ignores live changed config.
- Unknown/future schema, corrupt/truncated/reordered records, hash mismatch, or
  invalid snapshot fail closed with `Integrity-Error`; no fallback to
  in-memory/unverified plan occurs.
- Intent-before-dispatch and crash-window tests prove completed actions are not
  duplicated, ambiguous/incomplete actions are not re-executed, and idempotency
  keys reconcile correctly with action journal/gate.
- Stale lease/epoch/concurrent writer/duplicate sequence is rejected; branch
  suspension blocks planning/resume until permitted.
- Mandate/scope/policy/budget/graph version change invalidates stale plan;
  dispatch still runs full gate checks and fails closed on any mismatch.
- Retention/compaction tests use tiny configured values, preserve active state and
  graph/evidence/audit semantics, create verified checkpoints, and never use
  hard-coded thresholds or generic chain rotation.
- Planner records/evidence contain no secrets/raw payloads and are bounded.
- Benchmarks assert planner decision p95 < 100 ms and unchanged ADR-0012 graph
  load+plan budgets; implementation PR reports append/load/snapshot/replay p95
  and memory before/after.
- Planner-only scope is enforced: tests prove no E4 worker/fan-out behavior or
  additional authority is introduced by E1.

## Links

- Related ADRs: [ADR-0003](0003-risk-budget-and-adaptive-noise.md),
  [ADR-0005](0005-asset-graph-and-event-sourcing.md),
  [ADR-0006](0006-dynamic-cost-and-planner.md),
  [ADR-0011](0011-storage-persistence-and-recovery.md),
  [ADR-0012](0012-performance-and-benchmark-policy.md),
  [ADR-0013](0013-runtime-contracts.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0017](0017-findings-schema-v3-engagement-mode-and-evidence-audit.md),
  [ADR-0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md),
  [ADR-0024](0024-bounded-hierarchical-orchestration.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md),
  [threat model](../design/threat-model.md),
  [testing](../dev/testing.md)
- Plan: [risks](../plan/risks.md) (R-26),
  [acceptance criteria](../plan/acceptance-criteria.md),
  [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0023](../plan/adr-0023-summary.md)
