# Planner

## Purpose

Choose the next action that best advances the current goal for the lowest
expected cost, within the mandate, risk budget, and confidence thresholds.

## Inputs

- Asset graph snapshot and version.
- Structured `goal_selector`.
- Risk budget and detection score.
- Policy (cost weights, confidence thresholds).
- Available capabilities/tools.

## Cost factors

- structural distance/exposure;
- observed resistance/detection;
- expected information gain;
- business impact and blast radius;
- tier and authorization friction;
- remaining budget and concurrency;
- tool availability and expected runtime.

Costs are computed lazily and cached by graph version + policy version.

## Goal selectors

Examples:

- `reduce_uncertainty(identity_id)`;
- `validate_impact(data_id)`;
- `prove_identity(identity_id)`;
- `prove_service_exposure(service_id)`;
- `map_service(service_id)`;
- `discover_neighbors(host_id)`.

A selector is structured, versioned data, not free-form prompt text; it is
logged and reviewable:

```json
{
  "version": "1.0",
  "selectors": [
    {
      "selector_id": "goal-identity-1",
      "kind": "reduce_uncertainty",
      "target_type": "Identity",
      "target_id": "identity-1",
      "priority": 80,
      "max_risk_tier": 1
    }
  ]
}
```

### Validation

- `kind` is one of `reduce_uncertainty`, `validate_impact`, `prove_identity`,
  `prove_service_exposure`, `map_service`, `discover_neighbors`.
- `target_type` must be an AssetGraph node type compatible with the goal kind:
  `reduce_uncertainty` accepts any node type; `validate_impact` accepts `Data`,
  `BusinessAsset`, `Service`, `Host`, `Endpoint`, `Finding`;
  `prove_identity` accepts `Identity`; `prove_service_exposure` and
  `map_service` accept `Service`, `Host`, `Endpoint`; `discover_neighbors`
  accepts `Host`, `Service`, `Identity`, `Data`, `BusinessAsset`, `Endpoint`.
- `priority` is an integer in `0..100`; `max_risk_tier` is an integer in
  `0..3` (a selector-level constraint consumed by planner search, not an
  authorization bypass).
- Validation fails closed: unknown or missing fields, unsupported
  versions/kinds/target types, invalid ranges or booleans, duplicate
  `selector_id` values, control characters, and secrets are rejected.
- `selector_id` and `target_id` are bounded identifiers; no free-form prompt or
  rationale is accepted from input.

### Selection and conflicts

- Selectors are ordered by priority descending, then `selector_id` ascending
  for deterministic tie-breaking.
- Conflicts are evaluated only on the same `(target_type, target_id)`. Two
  selectors conflict when they request the same goal kind, or when one is
  `validate_impact` and the other is any different goal kind on that target.
  Other different-kind goals on the same target are complementary and remain
  selected together.
- On a conflict, the higher-priority selector wins; equal priority is resolved
  by the smaller `selector_id`. The losing selector is reported in `rejected`
  with `reason` (`duplicate_goal_kind` or `incompatible_goal_kinds`),
  `conflicting_selector_id`, and `resolution` (`higher_priority`,
  `stable_tie_break`, or `operator_override`).
- `override_selector_id` must reference an existing selector in the set. The
  overridden selector is selected first and wins conflicts with
  `resolution="operator_override"`; this is audited through `override_applied`,
  `override_selector_id`, and `rationale`. It resolves goal conflicts only and
  never bypasses the gate, scope, budget, or evidence checks.
- Empty selector sets produce an empty selection with rationale
  `no goal selectors`.

### Implementation (S4b-2)

`scripts/lib/goal_selectors.py` provides `GoalKind`, `GoalSelector`,
`GoalSelectorSet`, `GoalSelection`, `GoalRejection`, and `select_goals`, with
strict fail-closed parsing and deterministic JSON-compatible serialization.
Tests live in `scripts/tests/test_goal_selectors.py`. Planner integration of
goal selectors is completed with the path-search work in S4b-3/S4b-4; the
existing greedy planner remains the active execution baseline until then.

## Search

- Dijkstra/A* for cheapest useful path.
- k-shortest for alternatives.
- Pruning by confidence, capability, and budget.
- Deterministic ordering for ties (stable node/action IDs).

## Output

```json
{
  "action_id": "http_probe",
  "target": "https://app.example.test/login",
  "tier": 1,
  "expected_cost": 0.12,
  "expected_value": 0.40,
  "min_confidence": 0.30,
  "reservation": {"requests": 4, "concurrency": 1},
  "alternatives": [
    {"action_id": "dir_bruteforce", "reason_rejected": "higher detection cost"}
  ],
  "rationale": "lowest cost path to reduce login uncertainty",
  "degraded": false
}
```

## Fallback

On timeout, missing costs, or graph size beyond the limit:

- use cached costs;
- use greedy selection by value/cost;
- log `degraded`;
- preserve all gate/scope/budget/evidence checks.

## Tests

- Determinism.
- Lower-risk choice at equal value.
- Resistance increases cost.
- Confidence threshold blocks high-impact action.
- Capability filtering.
- Degraded fallback safety.
- Alternatives/rationale presence.

## Current implementation (S2-5 baseline)

`scripts/lib/planner.py` provides the deterministic greedy baseline consumed
by `MissionController`. It validates a versioned policy, estimates cost from
base/tier/requests/destructive/resistance weights, derives expected value and
minimum confidence from action metadata or technique cards, and filters by
applicability, capability, confidence, budget/integrity status, and detection
ceiling. Feasible candidates are ordered by phase, then expected value
descending, risk tier ascending, expected cost ascending, and action ID.
The result includes rejected alternatives, rationale, reservation, policy
version, and `degraded`; invalid policy/detection/value metadata triggers a
safe fallback that remains subject to budget and gate checks. S4b-1 adds
`scripts/lib/dynamic_cost.py` and S4b-2 adds `scripts/lib/goal_selectors.py`;
these modules are not yet wired into the active planner. Dynamic graph search
and Dijkstra/A*/k-shortest remain in S4b.
