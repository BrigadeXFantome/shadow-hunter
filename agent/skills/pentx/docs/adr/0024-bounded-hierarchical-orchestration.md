# ADR-0024 — Bounded hierarchical orchestration

- **Status:** Proposed — not implemented / deferred
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current runtime is single-agent and single-branch. E4 considers letting a
planner delegate bounded work to child planners/workers, which could improve
parallel exploration but risks unbounded fan-out, self-replicating swarms,
duplicated side effects, stale workers, budget overspend, identity/authority
leakage, and bypass of gate/scope/approval/evidence controls (R-26 and R-18).

ADR-0018 defers E4 implementation until after E1 (ADR-0023) is accepted and
implemented, and authorizes study only. This ADR sets the bounds and safety
contract for any future implementation; it does not authorize runtime code, a
scheduler, or concurrency in the current runtime.

## Decision drivers

- Hard, explicit limits on hierarchy depth, fan-out, total nodes, concurrency,
  timeouts, leases, and resources; no open-ended swarm.
- Every worker action remains individually gated, budgeted, scoped, approved
  when required, and audited; parent authority is never ambiently inherited.
- Atomic budget subdivision with no overspend or hidden transfer.
- Durable leases/epochs and idempotency prevent stale/duplicate execution and
  duplicate side effects after crashes or suspensions.
- Correlate every node/action with mission, branch, actor, request, parent, and
  root planner state; no ambient identity.
- Depend on E1 durable planning state and existing execution/isolation
  contracts; introduce no new execution primitive.
- Preserve branch isolation and fail-closed cancellation on suspension, lease
  loss, or integrity errors.
- Keep ADR-0012 performance budgets unchanged and bound memory/CPU.

## Considered options

1. **Unbounded recursive/parallel worker spawning.** Rejected: DoS, duplicate
   work, uncontrolled authority and cost, impossible to audit.
2. **Two-level static fan-out with no hierarchy.** Simpler but still needs all
   budget/lease/dedupe controls; chosen contract generalizes bounded hierarchy
   (depth up to 2) instead of special-casing one level.
3. **Bounded hierarchy over durable E1 planner state with explicit per-node
   budgets/leases and full per-action gates.** Chosen, implementation deferred.
4. **Delegate authority wholesale to child agents.** Rejected: violates
   least-authority and explicit correlation; child permissions must be a
   subset of approved parent authority and current policy.

## Decision outcome

### Scope and status

- E4 implementation is **DEFERRED**. It MUST NOT start before an accepted E1
  implementation provides durable planner state/events, lease-safe concurrency,
  deterministic replay, and corrupted-state fail-closed behavior.
- E4 adds orchestration only. It MUST NOT introduce new sandbox, proxy, tool,
  scope, or approval mechanisms; shell/Kali actions still use ADR-0021,
  network traffic uses ADR-0020, and dynamic tools use ADR-0022.
- The current single-agent/single-branch runtime, `--swarm`/`--obscura`
  unavailable flags, and existing security checks remain unchanged until a
  separately approved implementation.

### Hard ceilings and bounds

The implementation MUST enforce finite, validated, operator-visible hard
ceilings. Until a superseding ADR sets different values, the reference maxima
are:

| Dimension | Hard maximum / rule |
|---|---|
| Hierarchy depth | `MAX_DEPTH = 2` (root planner at depth 0; children at depth 1; grandchildren at depth 2; deeper nodes are rejected) |
| Fan-out per node | `MAX_FANOUT = 4` direct children per node |
| Total nodes per mission | `MAX_TOTAL_NODES = 21` including root |
| Active workers per mission | `MAX_ACTIVE_WORKERS = 4` executing concurrently |
| Worker lease | `DEFAULT_WORKER_LEASE_TTL = 30 s`, `MAX_WORKER_LEASE_TTL = 300 s`; renewed only within parent/mission/mandate validity |
| Work-item timeout | `DEFAULT_WORK_ITEM_TIMEOUT = 60 s`, `MAX_WORK_ITEM_TIMEOUT = 300 s`; action-level tool timeouts may be shorter, and no work item may outlive its lease, parent, branch, mandate, or remaining wall-clock budget |
| Budget | Each node receives an explicit subdivision of its parent's remaining budget; child allocations sum to no more than the parent's remaining allocatable budget; per-action budgets are reserved atomically via ADR-0003 |
| Resources | Every executing worker is subject to ADR-0012 and applicable host/container resource ceilings; no worker may reserve beyond available bounded resources |

- Missing, malformed, non-finite, negative, or above-maximum bounds MUST reject
  orchestration before any worker starts. Limits may be configured lower per
  mission/policy but never raised above these maxima without a superseding ADR.
- Workers MUST NOT spawn children unless the policy explicitly allows
  delegation, the parent has remaining depth/fan-out/total-node capacity, and
  the child receives an explicit budget allocation. Unauthorized spawn attempts
  are rejected, recorded, and repeated attempts trigger branch suspension.

### Authority, identity, and budget

- Every node and work item MUST carry a stable work ID (canonical dedupe key),
  `mission_id`, `branch_id`, `ActorRef`, `request_id`, root planner state/event
  reference, `parent_id`, depth, immutable scope version/hash, policy version,
  and active lease/epoch. Missing, stale, ambiguous, or mismatched identifiers
  deny start and reject results.
- Delegation MUST use the intersection of the parent's approved authority and
  current policy: a child cannot widen scope, increase risk tier, add tools,
  extend a mandate, or exceed parent/action ceilings. Every action a worker
  dispatches MUST still pass the full gate, mandate, scope resolver, risk
  budget, approval, destruction, and evidence checks; a parent approval or plan
  NEVER implies child action approval.
- Budgets are reserved atomically per action and per worker allocation. Child
  allocations plus parent reservations MUST NOT exceed the parent's remaining
  budget at any time; concurrent reservations are synchronized transactionally.
  Oversubscription, budget transfer without explicit operator/policy action, or
  negative/ambiguous balances fail closed and block the affected branch. Unused
  allocations are released only through the normal accounting path.
- No implicit worker permissions from shared process memory, filesystem,
  environment, or inherited tokens. Credentials remain scoped to the approved
  execution contract; a worker receives no host secrets.

### Leases, deduplication, and lifecycle

- Every worker and work item requires a durable, unexpired lease/epoch bound to
  its parent, mission, branch, actor, and request. Workers with expired, stale,
  suspended, superseded, or wrong-owner leases cannot start and their results
  MUST be rejected. Lease renewal, release, and reassignment are audited and
  subject to compare-and-swap.
- Work items have a stable canonical idempotency/dedupe key. Duplicate requests
  with the same key MUST deduplicate to one execution or return the recorded
  result/conflict; they MUST NOT dispatch the action twice. Action journal and
  gate records provide at-most-once dispatch reconciliation across restarts.
- Cancellation, timeout, budget exhaustion, lease loss, branch suspension,
  integrity error, or operator stop MUST cascade to all descendant work:
  pending work is cancelled, active executors are stopped/killed/reaped under
  their execution contract, and orphaned labelled workers are reconciled and
  terminated on recovery. Results arriving after cancellation are discarded and
  audited, never merged as success.
- Orphan workers, stale schedulers, or cleanup failures MUST block new starts
  and raise operator-visible fail-closed errors.

### Results, persistence, and evidence

- E1 durable planning state records orchestration tree creation, budget
  allocations, lease transitions, work intents/outcomes, cancellations, and
  recovery markers so replay deterministically reconstructs the tree and proves
  bounds. Recovery MUST NOT re-dispatch completed or ambiguous work; ambiguous
  dispatch is marked interrupted/fail-closed.
- Worker results are untrusted observations. They enter the AssetGraph/evidence
  pipeline only through validated ingestion with source provenance, schema
  checks, confidence/conflict handling, and redaction; they do not grant
  authority, auto-approve, or bypass gate/evidence rules. No secrets or raw
  payloads are stored in orchestration records.
- Operator inspection MUST show depth/fan-out/active workers/total nodes,
  allocations and remaining budgets, leases/epochs, status, cancellation/
  suspension cascades, and integrity errors. Retention and compaction follow
  ADR-0015; D2c remains deferred and no parallel generic audit chain is added.
- Crash/tampering with orchestration/planner state is an `Integrity-Error`:
  active orchestration halts fail-closed, invalid results are not accepted, and
  read-only inspection remains available. No degraded mode may increase
  fan-out, concurrency, timeout, or reuse stale leases.

## Consequences

### Positive

- Parallel exploration can be studied without permitting runaway fan-out,
  budget leaks, duplicate side effects, or orphaned workers.
- Every action remains individually permissioned and auditable, preserving the
  existing safety doctrine.
- Reference hard ceilings make tests and operator expectations concrete.

### Negative

- Reference limits are conservative and may limit legitimate large missions;
  changing them requires a superseding ADR.
- Durable leases/dedup/replay and cascade cleanup add significant complexity.
- E4 cannot be delivered until E1 is implemented and validated.

### Risks

- **R-26 — unbounded fan-out/duplicate work/incomplete state.** Mitigation: hard
  depth/fan-out/total/concurrency/time limits, explicit budgets, dedupe keys,
  durable leases, durable E1 events, fail-closed bounds.
- **R-18 — branch deadlock or collateral suspension.** Mitigation: branch-local
  state/leases and scoped cancellation; only affected branches suspend, while
  global integrity failures stop all active work and remain read-only.
- **Authority leakage through parent/child delegation.** Mitigation: explicit
  identity/correlation, subset intersection, per-action full gate; no ambient
  authority or inherited credentials.
- **Stale/duplicate side effects after lease expiry or crash.** Mitigation:
  epochs, CAS lease transitions, action journal idempotency/reconciliation,
  cascade stop/kill/reap, orphan recovery.
- **Resource exhaustion on Termux.** Mitigation: hard active-worker/concurrency
  limits, resource ceilings and fail-closed rejection when resources are
  unavailable.

## Security and operational impact

- **Threat model impact:** adds a delegation/scheduling layer as a target for
  privilege escalation, budget/lease confusion, replay, duplicate dispatch, and
  resource exhaustion. It grants no new permissions and each action retains its
  existing gate and evidence boundary.
- **Failure mode and fail-closed behavior:** any missing/exceeded bound,
  unauthorized spawn, stale/duplicate lease, correlation mismatch, budget
  oversubscription, invalid result, unavailable persistence, or corrupted state
  rejects the operation and/or halts affected work. Global integrity failures
  stop active orchestration; no degraded mode expands limits or bypasses safety.
- **Operator-visible changes:** hierarchy/tree view, budgets, leases, bounds,
  worker/cascade status, integrity alerts, and cancellation controls.
- **Migration and rollback:** no runtime change under this docs-only ADR.
  Enabling E4 requires E1 schema/events as a prerequisite; rollback disables
  orchestration without converting unverified worker results into authority.

## Compliance tests

- Missing/invalid bounds and any depth > 2, fan-out > 4, total nodes > 21,
  active workers > 4, lease > 300 s, or work timeout > 300 s are rejected before
  start; policy may lower but never raise limits; unauthorized spawn attempts
  fail closed and repeated attempts suspend the branch.
- Every node/work item requires complete mission/branch/actor/request/parent/
  root-state/scope/policy/lease correlation; missing/mismatched/stale/expired
  context denies start and rejects results; no ambient identity/subset
  escalation is possible.
- Budget subdivision sums never exceed parent remaining budget under concurrent
  reservations; overspend/transfer/unknown balance is denied; every worker
  action still invokes full gate/mandate/scope/budget/approval/evidence checks.
- Duplicate work keys deduplicate or conflict without double dispatch; stale
  lease/epoch results are discarded; crash recovery does not re-dispatch
  completed or ambiguous work and marks ambiguous work interrupted/fail-closed.
- Timeout, cancellation, lease loss, suspension, integrity error, and operator
  stop cascade through descendants, stop/kill/reap active work, discard late
  results, and recover labeled orphans; cleanup failure blocks new starts.
- E1 replay reconstructs tree/budget/lease/status deterministically; corrupted
  orchestration/planner state stops active orchestration with `Integrity-Error`
  and no fallback to larger limits or unverified state.
- Worker results are ingested only through validated provenance-aware graph/
  evidence paths; no prompts/results auto-approve, grant authority, or leak
  secrets; audit/retention is bounded and no generic chain rotation exists.
- Action/sandbox/proxy/tool paths remain governed by ADR-0020/0021/0022; no
  bypass or new execution primitive is introduced.
- Benchmarks prove unchanged ADR-0012 graph/planner/gate budgets and report
  per-node orchestration overhead and worst-case resource use on CI and Termux;
  E1 dependency is verified before any E4 code path is enabled.

## Links

- Related ADRs: [ADR-0003](0003-risk-budget-and-adaptive-noise.md),
  [ADR-0004](0004-destruction-tiers-and-branch-suspension.md),
  [ADR-0011](0011-storage-persistence-and-recovery.md),
  [ADR-0012](0012-performance-and-benchmark-policy.md),
  [ADR-0013](0013-runtime-contracts.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md),
  [ADR-0020](0020-mandatory-traffic-proxy-and-replayable-evidence.md),
  [ADR-0021](0021-sandboxed-shell-kali-execution-contract.md),
  [ADR-0022](0022-two-stage-dynamic-tools-skills-mcp-promotion.md),
  [ADR-0023](0023-persistent-event-driven-planner.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md),
  [threat model](../design/threat-model.md),
  [testing](../dev/testing.md)
- Plan: [risks](../plan/risks.md) (R-26, R-18),
  [acceptance criteria](../plan/acceptance-criteria.md),
  [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0024](../plan/adr-0024-summary.md)
