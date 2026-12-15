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
