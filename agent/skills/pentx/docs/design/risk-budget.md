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

## Implementation (S2-1)

- Module: `scripts/lib/risk_budget.py` — `RiskBudget`, `BudgetLimits`,
  `BudgetEstimate`, `BudgetReservation`, and typed `BudgetError` subclasses.
- Durable ledger: append-only JSONL (`risk-budget.jsonl`) with canonical JSON
  hash chain, `flock` plus process-local lock, `0600`, fsync, strict replay,
  TTL expiry, idempotent reservation IDs, and fail-closed corruption handling.
  The runtime schema is `docs/schemas/budget-event.schema.json`
  (schema version `1`, event types `configure`, `reconfigure`, `reservation`,
  `settlement`, `release`, `expiration`, `reset`, `detection`).
- Atomic operations: `reserve`, `settle`, `release`, `consume` (reserve and
  immediate settlement), `update_detection_score`, `reset`, `reconfigure`, and
  `verify`; `check`/`can_reserve` validate limits without mutating state.
- Gate/engine integration: `RiskGate` estimates costs through
  `RiskManager.estimate_budget` (with an action-based fallback), accepts
  explicit request/concurrency/destructive/detection overrides, persists
  branch usage, consumes atomically before every allowed decision including
  cache hits and human/preapproved paths, never consumes `PLAN` approvals, and
  denies fail-closed on `BudgetExceeded` or ledger integrity errors.
  `record_feedback` persists the updated detection score to the ledger.
- Mandate budget fields remain `requests`, `concurrency`, and
  `detection_score_max`; destructive potential defaults from
  `BudgetLimits.from_mandate` unless explicitly overridden.

## Implementation (S2-2)

- Module: `scripts/lib/baseline_calibration.py` — `CalibrationPolicy`,
  `CalibrationProbe`, `CalibrationSample`, `CalibrationResult`, `BaselineCalibrator`,
  and typed `CalibrationError` subclasses.
- Policy: `gate_policy.json` carries `calibration.max_duration_seconds` (default
  `300.0`), `calibration.rate_limit` (`0 < rate <= 1.0`, default `1.0`), and
  `calibration.request_timeout_seconds` (default `10.0`). The mandate budget
  schema stays limited to its three existing fields; the calibration policy is
  deliberately configured through the gate policy.
- Probes: only `GET` and `HEAD` are accepted; forbidden methods fail before any
  transport call. HTTP/HTTPS URLs require a host, reject credentials, control
  characters, and invalid ports. Targets without a scheme default to `http://`.
- Execution: `BaselineCalibrator` runs probes serially at a maximum of one
  request per second, enforces the duration cap by default at five minutes,
  clamps each request timeout to the remaining cap, supports cancellation
  before, during waits, and after transport calls, and fails fast on transport,
  clock, or sleep errors. The transport is injected (`transport(probe, *,
  timeout=...)`); no network client is embedded in the module.
- Results: `CalibrationResult` is versioned (`schema_version: 1`) and strict on
  deserialization. Completed results carry no active caps and no fallback flags;
  failure/cancellation results always carry `fallback=True`, `rate_limit=1.0`,
  and `concurrency=1`. Samples and error reasons redact URL credentials, query
  strings, fragments, and sensitive exception details.
- Gate: `RiskGate.apply_calibration()` accepts a `CalibrationResult` or strict
  mapping; absent, malformed, failed, or cancelled data forces the deterministic
  fallback. Success clears fallback caps. Every application invalidates the
  evaluation cache, bumps the epoch, fingerprints the calibration state, and
  writes a `calibration` audit event. `_profile_for()` caps concurrency and rate
  at the fallback and records `calibration fallback: 1 request/second,
  concurrency 1`.
- Mission: `MissionController._run_calibration()` runs after plan/action
  approvals and before the `running` state. Stored calibration is validated and
  reused across resumes; an optional `calibrator` is injected by callers. A
  missing calibrator, invalid stored result, exception, or fallback result is
  persisted as a deterministic fallback with an operator-visible notice.
  `mission/state.json`, `mission/execution.json`, and `mission/summary.md`
  expose the calibration outcome. Because no calibrator is supplied by default,
  active missions fail closed to one request/second and concurrency one rather
  than running uncalibrated.

## Implementation (S2-3)

- Module: `scripts/lib/detection_score.py` — `DetectionPolicy`,
  `DetectionSignal`, `DetectionScore`, `DetectionUpdate`, and typed errors.
  Policy version `1.0` defines bounded weights for `rate_limit_429`,
  `forbidden_403`, `unavailable_503`, `waf_challenge`, `latency_shift`,
  `connection_reset`, latency threshold `5000 ms`, decay `0.05` per success,
  five stable successes, and recovery threshold `0.2`.
- Scoring: active resistance signals add their weights and clip the score to
  `[0, 1]`; resistance reduces the adaptive factor immediately, while success
  decays the score and only a stable window at or below the recovery threshold
  allows progressive step-up. Invalid policies/signals fail closed.
- Gate/executor: `RiskGate.record_feedback()` persists the score, records
  policy version/signals/detection payloads, and keeps the legacy reduction
  codes compatible. `ResistanceSignal` and `ActionExecutor` recognize transport
  resets, WAF/challenge, latency, and status signals, including the observed
  resistance when a retry eventually succeeds. Mission observations expose the
  detection metadata and an AssetGraph-ready draft `budget_signal`; S4a remains
  responsible for durable graph-event hashing and envelope publication.

## Implementation (S2-4)

- Module: `scripts/lib/circuit_breaker.py` — `CircuitBreakerPolicy`,
  `BranchCircuitBreaker`, `CircuitGuardResult`, strict restore of durable
  branch state (`0600`, atomic replacement), and typed configuration/state
  errors.
- Policy and transitions: version `1.0`, `60 s` cooldown, sustained `429`/`503`
  threshold 2, Co-Pilot suspension at `80 %` and stop at `100 %`, optional
  detection-score ceiling. Open circuits cool down before re-planification;
  half-open permits exactly one recovery probe; failed probes reopen with a
  fresh cooldown. Operator resume is refused while open/stopped.
- Gate and budget integration: `RiskGate` bypasses cached decisions whenever
  the breaker is not closed, records every transition in audit, exposes status
  and branch resume, and persists the durable branch-scoped breaker state.
  Recovery probes skip only the detection-score ceiling through
  `RiskBudget.allow_detection_recovery`; request, concurrency,
  destructive, and mandatory scope/approval checks remain enforced. Malformed
  or cross-branch persisted state fails closed rather than resetting to closed.
- Mission and report: `MissionController` maps breaker states to mission
  suspension/exhaustion, emits operator notices and resume metadata, preserves
  blocked outcomes, re-plans after cooldown, and exposes an escaped
  `Circuit Breaker & Suspension` report section. Only the affected branch is
  suspended; unrelated branches retain their own breaker state.
