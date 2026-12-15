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
- `prove_service_exposure(service_id)`;
- `discover_neighbors(host_id)`.

A selector is data, not free-form prompt text; it is logged and reviewable.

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
