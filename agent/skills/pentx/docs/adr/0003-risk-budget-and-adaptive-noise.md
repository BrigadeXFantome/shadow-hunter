# ADR-0003 — Risk budget and adaptive noise

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current runtime has no explicit risk budget. It can retry on resistance,
increase concurrency, or continue a fixed pipeline without accounting for
detection risk. Per-action approvals are not a substitute for a mission-level
allowance, and static rate limits cannot adapt to a target's defensive behavior.

The agent needs a budget that is bounded by the mandate, calibrated from
observations, and enforced before an action executes.

## Decision drivers

- Keep noise proportional to mission value.
- Avoid detection runaway and accidental denial of service.
- Preserve tactical autonomy under Co-Pilot.
- Make budget state inspectable and testable.
- Work offline on Termux.

## Considered options

1. **Static request limits.** Simple but blind to target resistance and mission
   phase.
2. **Per-action approval.** Safe but unusable at scale.
3. **Dynamic risk budget with reservations and circuit breaker.** Chosen.
4. **External rate-limiting proxy.** Adds a service dependency and does not
   model destructive risk.

## Decision outcome

Each mission and each branch MUST have a `RiskBudget` with at least:

- request allowance and concurrency limit;
- detection-score ceiling;
- destructive-potential allowance (Tier 2/3);
- time window and expiry inherited from the mandate;
- reservation and settlement records so concurrent workers cannot overspend.

Rules:

- **Baseline calibration.** Before active testing, the agent MAY perform a
  bounded calibration using `GET`/`HEAD` requests at a low rate. The calibration
  is capped at 5 minutes by default and configurable in the mandate/policy. If
  calibration cannot complete, the fallback is **1 request/second** and
  concurrency 1.
- **Detection score.** The budget computes a normalized `[0, 1]` detection score
  from `429`, `403`, `503`, WAF challenge signatures, latency shifts, and
  connection resets. The scoring function and weights are versioned in policy.
- **Progressive increase.** Rate and concurrency increase only after sustained
  low detection score and successful responses. Any resistance signal reduces
  the rate and raises the score; the reduction MUST be immediate, not batched.
- **Reservations.** An action reserves estimated requests, concurrency, and
  destructive potential before execution. Unused reservations are released;
  actual usage is settled. Concurrent actions MUST NOT exceed the budget.
- **Circuit breaker.** If the detection score exceeds the mission ceiling, or
  the target returns sustained `429/503`, the branch MUST pause, cool down, and
  re-plan. It MUST NOT retry blindly.
- **Suspension threshold.** At 80% budget consumption, Co-Pilot MUST notify the
  operator and suspend the branch. Auto-Pilot may continue only within the
  mandate's explicit continuation policy, and must still stop at 100%.
- **Publishing resistance.** Resistance signals are written to the asset graph
  as contextual evidence so the planner can choose a lower-cost path.
- **No safety bypass.** A budget check MUST NOT be disabled by a performance
  fallback. Degraded mode may reduce graph features, not safety.
- **Journaling.** Every reservation, settlement, increase, decrease, pause, and
  circuit-break event is journaled with policy version and epoch.

## Consequences

### Positive

- Noise and detection risk become explicit, bounded, and auditable.
- The planner can trade cost against value with a real budget.
- Concurrent workers cannot overspend.
- Target resistance directly changes behavior.

### Negative

- Calibration adds a small pre-testing delay.
- Operators must understand and tune detection thresholds.
- Dynamic behavior is harder to test than static limits.

### Risks

- **Calibration itself is noisy.** Mitigation: low-rate `GET`/`HEAD`, short
  duration, and an explicit fallback.
- **Detection scoring can be gamed by a target.** Mitigation: combine multiple
  signals, version the weights, and keep a conservative ceiling.
- **Reservation bugs cause overspend.** Mitigation: atomic ledger operations and
  concurrency tests.

## Security and operational impact

- Failure mode: budget unavailable, ledger corrupt, or ceiling exceeded →
  suspend or deny.
- The dashboard shows remaining budget, detection score, and circuit-breaker
  state.
- The operator can adjust limits only by issuing a new mandate or a signed
  authorization event; a CLI flag cannot silently raise them.

## Compliance tests

- Concurrent reservations never exceed the request/concurrency limits.
- A `429`/`503` burst raises the detection score and pauses the branch.
- Calibration respects the 5-minute cap and the `GET`/`HEAD` restriction.
- Missing calibration data falls back to 1 request/second and concurrency 1.
- 80% consumption triggers suspension in Co-Pilot.
- A corrupt budget ledger denies rather than resetting silently.
- Degraded performance mode never bypasses budget checks.

## Links

- [`../design/risk-budget.md`](../design/risk-budget.md)
- ADR-0001, ADR-0006, ADR-0009
- Code: `risk_engine.py`, `risk_gate.py`, `execution_policy.py`,
  `scripts/lib/risk_budget.py` (planned)
- Tests: `test_risk_engine.py`, `test_execution_policy.py`,
  `scripts/tests/test_risk_budget.py` (planned)
