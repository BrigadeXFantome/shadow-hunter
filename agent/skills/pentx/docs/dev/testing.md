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
  `detection_score`, `circuit_breaker`, `destructive_gate`, `compensation`)
  >= 90%.
- Coverage is a floor, not a substitute for invariant tests.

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
python3 pentx.py --list-skill-packs
```

`python3 benchmark_graph.py` is planned for S4a (`scripts/benchmark_graph.py`
does not exist yet while S4a is `todo`) and is not an available current command.

CI runs the same checks on Python 3.11–3.14, plus Ruff, mypy, Bandit,
pip-audit, coverage, and CodeQL.
