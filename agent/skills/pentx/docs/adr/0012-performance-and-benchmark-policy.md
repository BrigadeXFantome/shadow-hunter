# ADR-0012 — Performance and benchmark policy

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The asset graph, planner, and confidence model add computation to every mission.
The target platform is Termux on ARM, where memory and CPU are limited. Without
explicit budgets, the new architecture could make the agent unusable or force
unsafe shortcuts.

Performance must be a tested constraint, not an aspiration.

## Decision drivers

- Remain usable on Termux/ARM.
- Bound memory and latency for 10k nodes / 50k edges.
- Degrade safely instead of blocking or bypassing safety.
- Detect regressions in CI.
- Keep benchmarks reproducible.

## Considered options

1. **No targets; optimize later.** Risks unusable releases.
2. **Server-only targets.** Ignores the primary platform.
3. **Explicit CI/Termux targets with a degraded fallback.** Chosen.
4. **Disable graph features on ARM.** Loses the core product value.

## Decision outcome

Performance targets:

| Operation | Environment | Target |
|---|---|---|
| Graph load + plan, 10k nodes / 50k edges | CI (ubuntu) | p95 < 750 ms |
| Graph load + plan, 10k nodes / 50k edges | Termux/ARM | p95 < 1,000 ms |
| Single planner decision | CI | p95 < 100 ms |
| Gate decision (no network) | CI | p95 < 20 ms |
| Memory, 10k/50k graph | Termux | bounded and documented |

Rules:

- A synthetic benchmark (`benchmark_graph.py`) generates reproducible 10k/50k
  graphs and measures cold/warm load, plan, and gate decisions.
- CI runs the benchmark and fails on a regression beyond the documented
  threshold. The Termux measurement is recorded in the release checklist.
- If a target is exceeded, the system MAY enter `degraded` mode:
  - use cached costs;
  - use the greedy planner;
  - reduce non-essential graph annotations.
- `degraded` MUST be logged and visible in the dashboard. It MUST NOT bypass the
  mandate, scope, budget, evidence, or approval checks.
- No unbounded caches: caches have size/age limits and are invalidated by policy,
  scope, and graph version.
- Benchmarks must not use the network or real targets.
- Performance changes require before/after numbers in the PR.
- The implementation provides `scripts/benchmark_graph.py` (Markdown/JSON,
  cold/warm load+plan, planner decision, no-network gate, p95, memory) and
  `scripts/lib/graph_performance.py` (`PerformanceBudget`, CI/Termux detection,
  `PENTX_*` overrides). Planner cost caches are bounded LRU/TTL entries keyed by
  policy, graph version, and scope; mission metadata and dashboard rows expose
  performance mode, load/plan timings, budget, reasons, cache stats, and the
  last violation.
- S4b-5 (`scripts/lib/planner.py`, `scripts/lib/decision_rationale.py`,
  `scripts/lib/path_search.py`, `scripts/lib/mission.py`): `Planner.plan`
  enforces `performance_budget`/`planner_decision_ms`, and on performance
  budget excess, missing/unavailable cost, `PathSearchError` cost-evaluation
  failure, `limit_exceeded`, or `graph_degraded` keeps the deterministic greedy
  action with `degraded=true`, a closed `fallback_reason`, and no incomplete
  path. `DecisionRationale` version `1.1` adds `fallback_reason` and
  `graph_degraded` while remaining able to read version `1.0` payloads.
  Mission controller derives `graph_degraded` from degraded graph state,
  snapshot fallback, or degraded performance mode (excluding hard
  `Integrity-Error`/`read_only` failures), propagates it to planner, trace,
  journal, metadata, dashboard/summary, and deduplicated operator notices.
  Degraded plans still pass through all gate, scope, budget, evidence, and
  approval checks.

## Consequences

### Positive

- Performance is a first-class, tested constraint.
- Termux usability is protected.
- Degradation is explicit and safe.
- Regressions are caught early.

### Negative

- Benchmark maintenance and CI time.
- Some features may be deferred or simplified on ARM.
- Synthetic benchmarks may not reflect all real missions.

### Risks

- **Benchmark overfitting.** Mitigation: scenario traces and periodic real
  mission measurements.
- **CI variance.** Mitigation: p95, warm-up, stable fixtures, and headroom for shared hosted runners (750 ms CI budget).
- **Degraded mode hiding a problem.** Mitigation: visible status and alerts.

## Security and operational impact

- Failure mode: timeout/limit → degraded mode or safe observation; never bypass
  safety.
- The dashboard shows performance mode and last benchmark.
- Release notes include benchmark results.

## Compliance tests

- `benchmark_graph.py` measures 10k/50k and emits JSON.
- CI fails when the p95 threshold is exceeded.
- Degraded mode is logged and preserves all safety checks.
- Planner fallback tests cover performance budget, missing costs, provider
  failure, path limits, `graph_degraded` propagation, summary/notice logging,
  and non-bypass of budget/gate/scope/evidence invariants
  (`scripts/tests/test_degraded_fallback.py`, `test_planner.py`,
  `test_graph_ingest.py`, `test_mission.py`).
- Caches are bounded and invalidated by policy/graph version.
- No network access in benchmarks.
- Memory usage is recorded and does not grow without bound.

## Links

- [`../design/architecture.md`](../design/architecture.md)
- ADR-0005, ADR-0006
- Code: `benchmark_planner.py`, `benchmark_graph.py`, `benchmark.py`,
  `trace_benchmark.py`, `scripts/lib/graph_performance.py`,
  `scripts/lib/planner.py`, `scripts/lib/path_search.py`,
  `scripts/lib/decision_rationale.py`, `scripts/lib/mission.py`
- Tests: `test_benchmark.py`, `test_trace_benchmark.py`,
  `test_graph_benchmark.py`, `test_graph_performance.py`,
  `test_degraded_fallback.py`, `test_planner.py`, `test_mission.py`
