# Testing

## Principles

- Hermetic: no network, no nmap/nuclei/sqlmap, no real targets.
- Deterministic: fake clock, fake IDs, fake executor, fixed fixtures.
- Safety-first: every invariant has a test that fails closed.
- Fast unit tests; heavier integration/benchmark tests are explicit.

## Test layers

1. **Unit** — parsers, normalization, confidence, cost, budget arithmetic.
2. **Integration** — mission/gate/planner/executor with a fake executor.
3. **Security invariants** — scope, mandate, ledger, evidence, secrets, API auth.
4. **Crash/recovery** — WAL/ledger corruption, snapshot+replay.
5. **Property-based** — CIDR/IPv6/IDN, budget invariants, confidence bounds.
6. **Benchmark** — 10k/50k graph, planner, gate.
7. **Soak** — 4h mission with simulated resistance (nightly/manual).

## Doctrine refactor

Old tests encode the legacy doctrine (advisory scope, non-blocking expiry,
hard-deny override). Do not delete them blindly.

1. Create `test/refactor-doctrine` from `feat/s0-fondations`.
2. Write the new invariant tests first (they should fail against the old code).
3. Implement/fix the behavior.
4. Adapt the old tests to the new doctrine with an ADR reference.
5. Merge the branch before the S0 gate.

## Coverage

- Global line coverage >= 85% on the autonomy core (`lib/`).
- Legacy phase/tool wrappers stay outside the unit coverage denominator in
  `pyproject.toml`; S0-6 covers their command construction with targeted
  injection tests. Rejoining the coverage perimeter requires an integration
  harness and remains a tracked follow-up.
- Safety modules (`approvals`, `execution_policy`, `risk_policy`,
  `action_journal`, `scope_context`, `scope_resolver`, `ephemeral_attestation`,
  `mandate`, `mandate_evolution`, `mandate_wizard`, `risk_budget`,
  `destruction_policy`, `destructive_window`, `baseline_calibration`,
  `detection_score`, `circuit_breaker`, `destructive_gate`, `compensation`,
  `runtime_contracts`, `module_registry`, `module_bindings`) >= 90%.
- Coverage is a floor, not a substitute for invariant tests.
- C1 command runtime tests cover registry closure, validation order,
  authorization, durable lease lifecycle/epochs/expiry, idempotency replay and
  conflict, secret-free audits, invalid results, crash recovery, corrupt logs,
  read-only projections, and the `branch.resume` pilot path.
- C2 registry tests cover strict catalog syntax/limits/secret rejection,
  duplicate/missing/cyclic declarations, topological ordering, exact
  `CommandRegistry` coherence, read-only module/agent projections, and
  observation schema `1.2` module/agent projections (carried in `1.3`).
- C3 binding tests cover immutable `module_id` → `CommandSpec` assignment,
  missing/duplicate/extra/ambiguous/wrong-owner/unknown bindings, collection
  limits and malformed values, secret-free errors, exhaustive validation with
  `ModuleRegistry.commands()`, the `mission-core` → `branch.resume` pilot
  binding, absence of dynamic loading, and read-only observation `schema 1.3`
  `bindings` projection/integrity errors.

C1–C3 were delivered via PR #59–#61 and included in S5, promoted to `main` via
PR #62 (`66a2416`, tag `pentx-autonomy-s5`). C4 (`pentx command`) is merged
into `main` via PR #63 (`44c34cb`); its `test_command_cli.py` suite covers the
operator commands, combined help output for `command` and `observe`, replay
without constructing `MissionController` or mutating mission files, lease
conflicts without touching files, and lazy controller construction after lease
validation. C4 adds no dynamic loading or extra authority. D4 (benchmark
stability and graph snapshot performance) is merged via PR #64 (`1819bca`),
with 20 measured samples / 2 warm-ups by default, CI JSON assertions, and
validation-preserving snapshot fast paths. D6 is merged via PR #65
(`c8c7869`) and adds `scripts/tests/test_docs_consistency.py` to verify
relative links, ADR index and summaries, canonical documents,
runtime/benchmark constants, and the PR template checklist. D1a (runner,
merged via PR #66, `517f34b`) is covered by
`scripts/tests/test_compensation_runner.py` (protocol bounds, allowlist,
secret scanning, timeout/cancel/terminate/reap, typed failures, explicit
in-process opt-in) and `test_compensation_runner_termux_smoke.py` (spawn smoke).
D1b (controller wiring, ADR-0014, on `feat/d1b-compensation-runner-wiring`) is
covered in `test_compensation.py` by the seven `CompensationRunnerWiringTest`
cases: fail-closed configuration, subprocess `noop` simulation and payload-free
traces, simulation selecting `noop` over a real adapter, allowlisted real
adapter execution plus unlisted rejection, unavailable runner without fallback,
runner error mapping, and pre-cancellation without spawning. Existing
compensation tests continue to cover explicit adapter objects, failure
blocking/suspension, journaling, idempotence, and timeouts. D1b validation
passed 1236 tests on the full suite.

## Deferred proposal tests (not current S5 tests)

D2–D5 and E1–E4 remain proposals to validate, not committed work. Before any
implementation, each accepted proposal must add fail-closed tests:

- `scope.propose`: evidence/justification required; auto-inclusion only for
  targets covered by the initial signed mandate; operator approval required for
  any expansion; denylist/forbidden-zone override attempts rejected; versioned
  scope transitions and stale/ambiguous proposals rejected.
- Mandatory traffic proxy: active-scope filtering and rate limiting at the
  network boundary; bypass/proxy unavailable fails closed; replayable evidence
  verifies and integrates with `ObservationService`.
- Sandboxed shell/Kali: isolated ephemeral container, bounded resources, no host
  secret/path escape, `BranchLease`/`ActorRef`/`request_id` correlation, stale
  or mismatched context rejected before execution.
- `tool.propose`: prototype cannot exit sandbox or be loaded directly; static
  analysis/validation and operator approval are mandatory before promotion into
  `ModuleRegistry`; failed/rejected promotion stays unrunnable.
- Persistent planner / bounded orchestration (after D1 and D2): deterministic
  replay across restarts, bounded fan-out/depth/timeouts, duplicate-work and
  stale-lease rejection, audit correlation.

## Required security tests

- Out-of-scope target denied; CNAME/CDN/IPv6/IDN cases.
- Expired/replayed/tampered approval denied.
- Tier 3 without two signals denied; with two signals labeled.
- Unauthenticated API mutation rejected.
- Finding without evidence cannot be `Confirmed`.
- Known secret patterns absent from reports.
- HTML injection escaped.
- Corrupted WAL/ledger stops execution.
- Degraded mode preserves all safety checks.

## Fixtures

- Use small synthetic graphs and HTTP exchanges.
- Do not commit real credentials, cookies, or target data.
- Use `.jsonl.example`/`.json` examples for docs and tests.
- Keep fixture sizes small; generate large graphs in code.

## Running

From `agent/skills/pentx/scripts`:

```bash
python3 -m pip install -r requirements.txt
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -q
python3 benchmark_planner.py
python3 benchmark_graph.py
python3 benchmark_graph.py --json-output /tmp/pentx-graph-benchmark.json
python3 pentx.py --list-skill-packs
```

`benchmark_graph.py` generates deterministic 10k/50k synthetic snapshots,
clears caches for cold load measurements, exercises warm load+plan, planner
decisions, and the no-network gate, records p95/memory, and fails when the
ADR-0012 `PerformanceBudget` is exceeded. It runs 20 measured samples after 2
unmeasured warm-ups by default; `--json-output PATH` writes the JSON report
while the Markdown summary stays on stdout. Budgets can be reviewed or overridden
with `PENTX_GRAPH_LOAD_PLAN_BUDGET_MS`, `PENTX_PLANNER_DECISION_BUDGET_MS`,
`PENTX_GATE_DECISION_BUDGET_MS`, and `PENTX_GRAPH_MAX_MEMORY_MB`; the benchmark
uses the 750 ms CI budget by default and 1,000 ms when Termux is detected.

CI runs the same checks on Python 3.11–3.14, including both benchmark scripts
and JSON output validation, plus Ruff, mypy, Bandit, pip-audit, coverage, and
CodeQL.
