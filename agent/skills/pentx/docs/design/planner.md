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
Tests live in `scripts/tests/test_goal_selectors.py`. S4b-4 wires the optional
goal/path context into `Planner.plan`; the existing greedy planner remains the
active execution baseline.

## Search

- Dijkstra/A* for cheapest useful path.
- k-shortest for alternatives.
- Pruning by confidence, capability, and budget.
- Deterministic ordering for ties (stable node/action IDs).

### Path search contract (S4b-3)

`scripts/lib/path_search.py` implements a deterministic, read-only search over
active `AssetGraph` nodes and outgoing active edges. A search request contains:

- `graph`: an `AssetGraph` snapshot; invalidated nodes and edges are ignored.
- `goal`: a `GoalSelector` (or mapping validated by S4b-2). Its target node must
  exist, be active, and match `target_type`.
- `source_id`: an active starting node.
- `cost_provider`: callable `(GraphEdge) -> CostInputs | mapping | None`. It
  must be deterministic and independent of path state so edge costs remain
  additive. `None` or `CostUnavailableError` marks the edge unavailable.
- `engine`: optional `DynamicCostEngine`; when omitted one is created for the
  graph version. An explicit engine must match `graph.graph_version` and its
  policy/scope versions are captured in the result.
- `algorithm`: `auto`, `dijkstra`, `astar`, or `k_shortest`.
- `k`: bounded alternative count (`1..10`; `k > 1` requires `k_shortest`).
- `limits`: optional `PathSearchLimits` (`max_expansions`, `max_hops`,
  `min_confidence`, `max_total_cost`).
- `heuristic`: optional callable `(node_id) -> number` for A*. It must return a
  finite, non-negative lower bound and be zero at the goal target; invalid
  values fail closed with `PathSearchError`.

`auto` resolves to `k_shortest` when `k > 1`, to `astar` when a heuristic is
provided, and to `dijkstra` otherwise. Dijkstra is the core shortest-path
search; A* uses the same cost model and deterministic tie-breaking; k-shortest
uses bounded Yen deviations over Dijkstra and returns distinct simple paths.

### Search failure and determinism rules

- Edges are evaluated lazily and cached per edge; costs are rounded to six
  decimal places and come from `DynamicCostEngine.evaluate`, so policy, graph
  and scope versions are validated on every estimate.
- Before costing, edges are pruned fail-closed with a recorded reason when
  `tier > goal.max_risk_tier`, `confidence < limits.min_confidence`,
  `tool_available` or `capability_available` is false, or the target node is
  inactive. Missing costs are recorded as `cost_unavailable`.
- Paths exceeding `max_hops` or `max_total_cost` are pruned with explicit
  reasons. Exceeding `max_expansions` returns `status="limit_exceeded"`,
  `degraded=true`, no paths, and `reason="max_expansions_exceeded"` instead of
  an incomplete or unsafe path.
- Malformed cost inputs, provider/engine failures, version mismatches, invalid
  heuristics, and invalid graph/goal inputs raise `PathSearchError`; no path is
  invented and secrets are not echoed.
- Neighbor traversal is sorted by edge ID and heap ties use stable
  `(cost, hops, node_id)` ordering. Result paths are ordered by
  `(total_cost, hops, node_ids, edge_ids)`.
- The search never executes actions, mutates the graph, or bypasses gate,
  scope, budget, or evidence checks. `max_risk_tier` and confidence limits are
  search filters, not authorization overrides.

### Search result

`PathSearchResult` is versioned (`1.0`) and serializes to JSON-compatible data:

```json
{
  "version": "1.0",
  "status": "found",
  "algorithm": "dijkstra",
  "goal": {"selector_id": "goal-1", "kind": "map_service", "target_type": "Service", "target_id": "svc-1"},
  "path": {
    "node_ids": ["host-1", "svc-1"],
    "edge_ids": ["e-1"],
    "steps": [{"edge_id": "e-1", "from_id": "host-1", "to_id": "svc-1", "action_id": "recon", "cost": 0.12, "tier": 1, "confidence": 0.9}],
    "total_cost": 0.12,
    "hops": 1
  },
  "alternatives": [],
  "pruned": [],
  "reason": "",
  "expansions": 2,
  "graph_version": "1",
  "policy_version": "1.0",
  "scope_fingerprint": "scope-1",
  "degraded": false
}
```

Statuses are `found`, `no_path`, and `limit_exceeded`. `path` is the best path
and `alternatives` contains up to `k - 1` additional paths; pruned edges are
sorted by `(edge_id, reason)`.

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
  "degraded": false,
  "fallback_reason": "",
  "graph_degraded": false
}
```

Every planner result also serializes `decision_rationale` (see below), while
the legacy `alternatives` and `rationale` fields remain available for
compatibility.

### Decision rationale (S4b-4/S4b-5)

`scripts/lib/decision_rationale.py` defines the versioned, fail-closed
`DecisionRationale` and `RejectedAlternative` records. Version `1.1` contains
the selected action, target, cost, value, tier, minimum confidence, reservation,
goal selector, selected path, full path-search result, rejected action/path
alternatives with closed reason codes, planner/path policy versions, graph
version, scope fingerprint, `degraded`, `fallback_reason`, and `graph_degraded`.
Readers also accept version `1.0` payloads, defaulting the two S4b-5 fields to
empty/false. Unknown fields, unsupported versions or reasons, invalid ranges,
secrets, non-finite numbers, and inconsistent alternatives fail closed with
`DecisionRationaleError`. Serialization (`to_dict()` / `to_json()`) is
deterministic and sorted.

`Planner.plan` accepts optional `goal`, `source_id`, `cost_provider`,
`path_limits`, `path_algorithm`, `path_k` (default `2`), `path_heuristic`, and
`path_engine`. When `goal` is supplied, `search_path(k>1)` is called and the
selected path plus rejected path alternatives are attached to the rationale and
summarized in `rationale` (`path_status`, `path_cost`, `path_hops`,
`path_alternatives`). Missing inputs and malformed searches fail closed;
`no_path` preserves the greedy plan with `path=null`, and `limit_exceeded`
propagates `degraded=true` with `fallback_reason="path_limit_exceeded"`. Path
search enriches the record only: action selection stays on the deterministic
greedy baseline and gate, scope, budget, and evidence checks are unchanged.

`MissionTrace.decision` serializes the complete plan including
`decision_rationale`. `ActionExecutor.execute(spec, plan=...)` validates and
adds the rationale to hash-chained `decision` and `settlement` journal event
details; `ActionJournal.verify()` and `replay()` remain compatible, and invalid
rationale input halts before journaling or execution. Tests live in
`scripts/tests/test_decision_rationale.py` and
`scripts/tests/test_degraded_fallback.py`.

### Degraded fallback (S4b-5)

`Planner.plan` and `next_action` accept `graph_degraded` and
`performance_budget` (a `PerformanceBudget`-like object or mapping with
`planner_decision_ms`/`enforce_degraded`). On a planner performance-budget
exceedance, unavailable/missing cost, cost provider or cost-input evaluation
failure (`PathCostEvaluationError`, a `PathSearchError` subclass), path
`limit_exceeded`, or `graph_degraded`, the planner keeps the deterministic
greedy action, marks `degraded=true`, selects a closed `fallback_reason`
(`graph_degraded`, `planner_decision_budget`, `cost_unavailable`,
`path_limit_exceeded`, invalid metadata reasons, or `degraded_mode`), and never
returns an incomplete path. Required path argument validation still fails
closed when degraded; optional path search is skipped when graph/performance
degradation is already known. Hitting the planner budget after a path search
discards that path result. Budget, gate, scope, evidence, and approval checks
remain fully enforced, and no feasible action still returns `None`.

`MissionController` derives `graph_degraded` from degraded graph status,
snapshot fallback, degraded performance mode, or
`_graph_performance_degraded`, while hard `Integrity-Error`/`read_only`
failures remain halted and never use fallback. It passes `graph_degraded` and
the active `PerformanceBudget` to the planner, records
`metadata["planner"]` (`action_id`, `degraded`, `fallback_reason`,
`graph_degraded`), and emits deduplicated `graph_degraded` and
`planner_degraded_fallback` notices. The plan/fallback fields flow through
`Plan.to_dict()`, `MissionTrace`, the hash-chained journal, and the mission
summary (`Graph degraded`, `Planner degraded`, `Planner fallback`,
`Planner graph degraded`). Missing cost/impact never fabricates a business
impact value; it stays `Not-Quantified`.

## Fallback

Implemented in S4b-5:

- Performance budget exceeded, missing costs, cost-provider failure, or
  `limit_exceeded`: keep deterministic greedy selection by value/cost, log
  `degraded` with a closed `fallback_reason`, and discard incomplete paths.
- Graph degraded / snapshot fallback / performance degraded: propagate
  `graph_degraded=true` and a deduplicated notice while continuing safe greedy
  planning with cached costs.
- Preserve every gate, approval, scope, budget, and evidence check.
- Hard graph integrity failures remain `read_only`/halted and never fall back.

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
safe fallback that remains subject to budget and gate checks. S4b-1 adds `scripts/lib/dynamic_cost.py`, S4b-2 adds
`scripts/lib/goal_selectors.py`, S4b-3 adds `scripts/lib/path_search.py` with
deterministic Dijkstra, A*, and bounded k-shortest path search, and S4b-4 adds
`scripts/lib/decision_rationale.py` with optional plan-time path context and
journaled rationales. S4b-5 completes degraded greedy fallback, budget/cost
failure handling, and `graph_degraded` propagation with visible logs and
summary rows while preserving all safety invariants.
