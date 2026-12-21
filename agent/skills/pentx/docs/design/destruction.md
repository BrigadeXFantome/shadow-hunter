# Destruction and branch suspension

**Status (2026-12-21):** implemented in Sprint 3 (S3-1–S3-5, PR #33–#38), closed
via PR #39 (`399d35e`), hardened via PR #41 (`83dae0e`), synced via PR #42
(`88cacd0`), and promoted to `main` via PR #40 (`d08bfbd`) under tag
`pentx-autonomy-s3`; 818 tests green.

## Purpose

Make state-changing and destructive actions exceptional, explicit, bounded, and
compensated, without stopping unrelated work.

## Tier classification

| Tier | Characteristics | Authorization |
|---|---|---|
| 0 | Passive, no mutation | Mandate + budget |
| 1 | Reversible active validation | Mandate + budget |
| 2 | State-changing, reversible with compensation | Mandate + approval + compensation |
| 3 | Destructive/irreversible | Two signals or signed window + compensation |

The action profile declares the tier. Unknown actions are denied by default.
Dynamic tier upgrades are forbidden; a new authorization is required.

## Authorization paths

### Ephemeral (two signals)

1. Mandate declares `ephemeral: true` for the root.
2. Machine attestation (label/tag) or network attestation (TXT/header) matches
   the mandate nonce and TTL.
3. Gate records `Auto-Approved-Ephemeral` with both evidence references.

Missing either signal → simulate or suspend.

### Signed window

A signed window is a distinct, bounded authorization for Tier 3 work; a plan
approval, human override, or gate cache entry never substitutes for it.

- `scripts/lib/destructive_window.py` signs a canonical JSON payload with
  HMAC-SHA256 under the mandate key, using the explicit domain
  `pentx.destructive-window.v1`.
- The payload binds `window_id`, `mandate_id`, `mandate_nonce`,
  `policy_version`, `policy_hash`, `theme`, canonical `targets`, `actions`,
  `tier: 3`, `not_before`, `expires_at`, `use_limit`, and the signature.
- Creation validates the mandate `max_tier`, mandate window constraints
  (`enabled`/`required`, time bounds, targets, actions, uses, TTL, and allowed
  themes), and policy `window_limits`. Duplicate or wildcard targets, actions,
  and themes are rejected.
- Verification checks the signature, shape, mandate/nonce/policy binding,
  expected window id, mandate constraints, policy limits, explicit target,
  theme, action, tier, and UTC time window.
- Consumption is atomic and idempotent under a per-store lock. A replay, an
  exhausted `use_limit`, a revoked window, a corrupt hash chain, or unsafe
  permissions fail closed. The append-only JSONL store and lock file are `0600`
  with no symlink following; the default store is
  `~/.pentx/windows/<mandate_id>/windows.jsonl`.
- `RiskGate` checks the signed window after scope, ledger integrity, mandate
  tier, and circuit checks and before the hard-deny refusal and budget
  consumption. The decision uses source `signed_window`, reason
  `signed_window_verified`, label `Signed-Window`, and records only safe window
  metadata in audit output. The raw signature is never logged.
- Operator CLI:
  `pentx mandate window issue|status|revoke` supports explicit targets,
  actions, theme, time bounds/TTL, use limit, window id, policy selection,
  store override, actor, and JSON output.
- Outside the declared target/theme/action/time window, missing or invalid
  signatures, replay, and revocation all deny; a window never widens scope,
  tier, or budget.

## Destructive batch

`DestructiveBatchRequest` in `scripts/lib/destructive_gate.py` groups actions
by theme and canonical target set. It includes:

- action list and tiers, with deterministic ordering;
- blast radius and affected targets;
- compensation plan reference;
- requested window/attestation reference;
- policy version and canonical request hash;
- operator decision and audit ID.

Batching reduces approval fatigue and makes risk visible. Wildcards, duplicate
targets/actions, unresolved or out-of-scope targets, mixed themes, unsupported
tiers, missing compensation plans, and excess action/target counts are rejected
fail-closed. `DestructiveBatchGate.request_batch()` submits one approval bound
by `request_hash` (`bth_<batch_id>`) and suspends only the affected branch.

`evaluate_batch()` requires the operator approval to be approved and revalidates
mandate, policy, scope, and approval metadata before authorizing. Each action is
verified individually: Tier 2 batches use operator approval, while Tier 3
actions require a signed window or two-signal ephemeral attestation. A signed
window is consumed once atomically; ephemeral evidence missing either signal
yields `Simulated` or `Suspended`. Simulation never consumes approval/window and
never resumes the branch. Resume happens only after successful authorization,
with unrelated branches untouched.

## Compensation

- Required for Tier 2/3 when the target state is restorable. Tier 2 requires a
  restorable plan; non-restorable plans are only valid for Tier 3 and use the
  strongest authorization path without making a false restoration promise.
- A plan carries `compensation_id`, `action_id`, strategy, snapshot/restore/
  verify references, a bounded timeout, an expected state hash, and whether
  restoration is possible.
- The plan and its hash are recorded before execution and bound into gate /
  batch decisions. State is captured before the action, then restored and
  verified after execution.
- Compensation is idempotent and journaled before and after. Failure sets
  `Compensation-Failed`, notifies the operator, and blocks further destructive
  actions in the branch through the circuit breaker.
- Simulation follows the same validation path with a no-op adapter and never
  invokes a destructive tool.

## Branch suspension

Triggers:

- scope extension or exclusion change;
- tier increase;
- 80% budget consumption;
- destructive batch;
- mandate or policy change;
- `Compensation-Failed`;
- missing or invalid signed window for a Tier 3 action.

Only the branch suspends. Other branches continue. `BranchCircuitBreaker`
persists typed suspension reasons (`scope_extension`, `scope_changed`,
`tier_escalation`, `destructive_batch`, `budget_suspended_80`,
`mandate_changed`, `policy_changed`, `compensation_failed`,
`signed_window_missing`, `signed_window_invalid`), the affected scope,
suspension timestamp, and the operator action required in the strict `0600`
per-branch state. `RiskGate` invalidates cache when the mandate or policy
changes and suspends the branch locally; Auto-Pilot only keeps explicitly
in-root auto scope amendments active. Decisions after suspension deny with
`branch_suspended` while the typed reason remains visible in breaker status,
mission notices, and audit output.

Resume requires an explicit operator decision, a compatible verified mandate,
and a fresh gate evaluation; a suspended branch never blocks unrelated
branches and resume is never automatic after destruction. Mission state and
the `Circuit Breaker & Suspension` report section expose the typed reason,
scope, timestamp, and required operator action.

## Simulation

Simulation uses the same planner/gate path but replaces execution with a
no-op adapter. It must never invoke a destructive tool. The result is labeled
`Simulated`.

## Tests

- Tier classification and unknown action denial.
- Two-signal success/failure.
- Window target/theme/time/replay.
- Batch blast radius and suspension.
- Compensation success/failure.
- Simulation never executes.

## Implementation (Sprint 3, complete)

- `scripts/lib/destruction_policy.py` owns the versioned action profile
  (`authorization_tier`, reversibility, blast radius, compensation requirement)
  and refuses unknown or malformed profiles. This authorization tier remains
  distinct from the risk engine's dynamic `risk_tier`.
- `scripts/lib/destructive_window.py` provides canonical, domain-separated
  HMAC-SHA256 signed windows, a `0600` hash-chained consumption store, atomic
  single-use consumption, and gate integration before the hard-deny refusal.
  Existing two-signal ephemeral attestation from S1-4 remains the alternate
  Tier 3 path.
- `scripts/lib/destructive_gate.py` groups requests by theme and canonical
  target set, binds batch/request hashes to approvals and gate decisions, and
  triggers branch suspension. `BranchCircuitBreaker.suspend()` isolates the
  affected branch until an operator decision and fresh gate evaluation.
- `scripts/lib/compensation.py` supplies the compensation-plan contract and
  verified snapshot/execute/verify flow. `ActionExecutor` refuses Tier 2/3
  actions without a valid plan before execution, journals before/after
  compensation events, and settles successful runs as `Compensated` or
  `Simulated`. Failure records `Compensation-Failed`, notifies the operator,
  and blocks further destructive actions in the branch; gates bind the
  compensation plan hash to their decisions.
- `circuit_breaker.py` and `mission.py` are extended with typed suspension
  reasons and explicit resume semantics rather than a second state machine.
  The full work breakdown, ordering, test matrix, and exit gate are recorded in
  [`../plan/sprint-3-destruction.md`](../plan/sprint-3-destruction.md); S3 and
  its gate are complete.
