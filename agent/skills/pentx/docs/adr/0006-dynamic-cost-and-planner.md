# ADR-0006 — Dynamic cost and risk-aware planner

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current planner follows a short, deterministic action list. It does not
compare alternatives, account for target resistance, use confidence, or explain
why an action was chosen. This makes "least resistance" a slogan rather than a
mechanism.

The planner must choose the next action from a dynamic graph, within a budget,
and produce an auditable rationale.

## Decision drivers

- Prefer the cheapest action that answers the current goal.
- Adapt to resistance and uncertainty.
- Keep planning fast on ARM.
- Provide alternatives and explanations.
- Fail safely when the graph or cost engine is unavailable.

## Considered options

1. **Static priority list.** Predictable but blind to context.
2. **LLM-only planning.** Flexible but non-deterministic and hard to audit.
3. **Cost-based graph search with goal selectors.** Chosen.
4. **Brute-force enumeration.** Too slow at 10k/50k.

## Decision outcome

The planner MUST use a `DynamicCostEngine` that computes an action's cost from:

- structural exposure and path length;
- observed resistance and detection score;
- confidence and expected information gain;
- business impact and blast radius;
- remaining risk budget and tier;
- tool availability and capability constraints.

Rules:

- Costs are evaluated lazily and versioned by policy and graph version.
- The planner MUST expose structured `goal_selector` objects (for example,
  "reduce uncertainty on identity X", "validate impact on data Y").
- The planner MUST consider alternatives and return the chosen plan with:
  - action, target, expected cost, expected value, tier, confidence threshold;
  - at least one rejected alternative and the reason;
  - the budget reservation.
- Search MAY use Dijkstra, A*, or k-shortest paths. The exact algorithm is an
  implementation detail, but the result MUST be deterministic for the same graph,
  policy, and budget state.
- The planner MUST NOT execute an action whose capability is unavailable or
  whose confidence is below the action's `min_confidence`.
- On a performance limit or missing cost data, the planner MAY fall back to a
  **greedy** candidate selection. The fallback MUST be logged as `degraded` and
  MUST NOT bypass the gate, mandate, scope, or budget.
- Every plan decision is journaled with graph version, policy version, cost
  inputs, alternatives, and the selected action.

## Consequences

### Positive

- The agent can adapt to resistance and choose cheaper paths.
- Decisions are explainable and reproducible.
- The planner respects the risk budget by construction.
- Alternatives make reviews and post-mortems useful.

### Negative

- More computation per decision; requires benchmarks.
- Cost weights need calibration and versioning.
- Determinism across floating-point platforms needs care.

### Risks

- **Cost-model gaming** by a target. Mitigation: combine signals, version
  weights, and keep a conservative ceiling.
- **Search latency** on large graphs. Mitigation: pruning, caching, and the
  greedy degraded fallback.
- **Overfitting to synthetic benchmarks.** Mitigation: scenario tests and
  real-mission traces.

## Security and operational impact

- Failure mode: no feasible action or cost data → choose a safe observation,
  suspend, or report; never bypass the gate.
- The dashboard shows the chosen action, alternatives, cost, and rationale.
- The operator can inspect and override the goal selector.

## Compliance tests

- The same graph/policy/budget produces the same plan.
- A lower-cost, lower-risk alternative is preferred when value is equal.
- A high detection score raises cost and selects a stealthier action.
- An action below `min_confidence` is not selected.
- A missing tool removes the action from the feasible set.
- The greedy fallback is logged and still respects scope/budget.
- Plan records include alternatives and rationale.

## Links

- [`../design/planner.md`](../design/planner.md)
- ADR-0003, ADR-0005, ADR-0007
- Code: `planner.py` (`PlannerCostCache` borné/invalidable, mode dégradé),
  `action_registry.py`, `execution_policy.py`,
  `scripts/lib/dynamic_cost.py`, `scripts/lib/goal_selectors.py`,
  `scripts/lib/path_search.py`, `scripts/lib/decision_rationale.py`
- Tests: `test_mission.py`, `test_planner.py`, `test_graph_performance.py`,
  `benchmark_planner.py`, `benchmark_graph.py`,
  `scripts/tests/test_dynamic_cost.py`,
  `scripts/tests/test_goal_selectors.py`,
  `scripts/tests/test_path_search.py`,
  `scripts/tests/test_decision_rationale.py`
