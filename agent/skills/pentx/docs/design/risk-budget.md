# Risk budget

## Purpose

Bound the noise, concurrency, detection risk, and destructive potential of a
mission/branch, and adapt to observed target resistance without bypassing safety.

## State

- `limits`: requests, concurrency, detection score ceiling, destructive potential.
- `reserved`: current outstanding reservations.
- `settled`: actual usage and current detection score.
- `epoch`: increments on policy/scope/mandate change.
- `policy_version`: scoring and limits version.

## Reservation algorithm

1. Planner estimates requests, concurrency, and destructive potential.
2. `reserve()` atomically checks `reserved + settled + estimate <= limits`.
3. On success, returns a reservation ID and the constraints for the executor.
4. On failure, returns `budget_exceeded`; the planner chooses a cheaper action or
   suspends.
5. After execution, `settle()` records actuals and releases the difference.
6. Cancellation calls `release()`.

All operations are idempotent by reservation ID and journaled.

## Detection score

Inputs:

- 429/403/503 rates;
- WAF/challenge signatures;
- latency percentile shifts;
- connection resets/timeouts.

Output: `[0, 1]`, versioned weights, with a short observation window. A
resistance signal reduces rate/concurrency immediately; increases are
progressive and require a stable window.

## Circuit breaker

- Open when the score exceeds the mission ceiling or 429/503 is sustained.
- Cooldown, then re-plan. No blind retry.
- Publish the resistance event to the graph.

## Suspension

- Co-Pilot: suspend the branch at 80% consumption.
- Auto-Pilot: continue within the mandate's explicit policy, stop at 100%.
- Integrity/policy change: suspend/reset reservations as appropriate.

## Degraded mode

- May use cached costs or greedy planning.
- Must not skip budget, scope, mandate, evidence, or approval checks.

## Tests

- Concurrent reservations never overspend.
- Settlement/release correctness.
- 429 burst raises score and pauses.
- Calibration cap and fallback 1 req/s.
- 80%/100% behavior.
- Epoch invalidation.
