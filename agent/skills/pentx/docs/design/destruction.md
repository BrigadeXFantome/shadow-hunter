# Destruction and branch suspension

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

- Operator signs target set, theme, start/end, mandate nonce, and use limit.
- The window is single-use and checked for every action in the batch.
- Outside the window → deny.
- Replay → deny.

## Destructive batch

`DestructiveBatchRequest` groups actions by theme and target set. It includes:

- action list and tiers;
- blast radius and affected assets;
- compensation plan;
- requested window/attestation;
- operator decision and audit ID.

Batching reduces approval fatigue and makes risk visible.

## Compensation

- Required for Tier 2/3 when the target state is restorable.
- The plan is recorded before execution.
- After execution, compensation is verified; failure sets
  `Compensation-Failed`, notifies the operator, and blocks further destructive
  actions in the branch.

## Branch suspension

Triggers:

- scope extension;
- tier increase;
- 80% budget consumption;
- destructive batch;
- mandate/policy change.

Only the branch suspends. Other branches continue. Resume requires an operator
decision and a fresh gate evaluation.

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

## Implementation slices (Sprint 3 plan)

- `scripts/lib/destruction_policy.py` owns the versioned action profile
  (`authorization_tier`, reversibility, blast radius, compensation requirement)
  and refuses unknown or malformed profiles. This authorization tier remains
  distinct from the risk engine's dynamic `risk_tier`.
- `scripts/lib/destructive_window.py` provides canonical, domain-separated
  HMAC-SHA256 signed windows, a `0600` hash-chained consumption store, atomic
  single-use consumption, and gate integration before the hard-deny refusal.
  Existing two-signal ephemeral attestation from S1-4 remains the alternate
  Tier 3 path.
- `scripts/lib/destructive_batch.py` groups requests by theme and canonical
  target set, binds batch/request hashes to approvals and gate decisions, and
  triggers branch suspension.
- `scripts/lib/compensation.py` supplies the compensation-plan contract and
  verified snapshot/execute/verify flow. Failure records
  `Compensation-Failed`, notifies the operator, and blocks further destructive
  actions in the branch.
- `circuit_breaker.py` and `mission.py` are extended with typed suspension
  reasons and explicit resume semantics rather than a second state machine.
  The full work breakdown, ordering, test matrix, and exit gate are in
  [`../plan/sprint-3-destruction.md`](../plan/sprint-3-destruction.md).
