# ADR-0014 — Bounded fail-closed compensation runner and controller wiring

- **Status:** Accepted
- **Date:** 2026-12-26
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Compensation capture, restore, and verification previously ran inside the main
runtime process through adapters invoked in a daemon thread bounded by a
timeout. A Python thread cannot be killed safely: a timed-out adapter can keep
mutating the target after the controller has marked compensation as failed.
This is risk R-21 in the risk register.

The in-process path also left several gaps:

- arbitrary adapter code ran with the full runtime process state;
- simulation selected an in-process `NoOpCompensationAdapter` regardless of any
  configured isolation mode;
- results and journal events did not state which execution mode ran, whether
  in-process execution was explicitly chosen, or whether a fallback occurred;
- there was no contractual boundary for bounded adapter input/output, secret
  scanning, adapter allowlisting, cancellation, or worker termination/reaping.

D1a introduced a bounded compensation runner contract and its tests (PR #66).
D1b must make that runner the default for `CompensationController`, route
simulation through the allowlisted `noop` adapter in a spawned worker, and keep
every failure closed without silent fallback.

## Decision drivers

- Fail closed when isolation is unavailable, misconfigured, or rejects an
  adapter; never silently return to in-process adapter execution.
- Bound worker execution and I/O, cancel or terminate stuck operations, and reap
  workers deterministically.
- Allowlist adapter references explicitly; only the `noop` adapter is allowed
  by default.
- Keep payloads, snapshots, targets, and secrets out of trace/audit records.
- Preserve compatibility for callers that explicitly supply an adapter object.
- Stay standard-library-only and compatible with Python 3.11 and Termux.
- Provide deterministic, testable error and trace contracts.

## Considered options

1. **Keep daemon-thread timeouts only.** Minimal change, but does not address
   R-21: timed-out adapters continue running and can leave partial side effects.
2. **Replace the thread path with a fixed subprocess wrapper outside the
   contract.** Improves basic isolation but leaves protocol framing, bounds,
   allowlisting, cancellation, and error mapping ad hoc and inconsistent.
3. **Add a bounded runner contract, use the spawned runner by default, and make
   in-process execution an explicit opt-in.** Chosen. Simulation also goes
   through the spawned `noop` adapter, while explicitly injected adapter objects
   remain a clearly traced compatibility path.
4. **Require an OS container or cgroup sandbox for every compensation call.**
   Stronger isolation, but unavailable and too heavy for the Termux-first
   runtime; container isolation remains a deferred D5/E3 proposal.

## Decision outcome

Add `agent/skills/pentx/scripts/lib/compensation_runner.py` as the normative
runner boundary (D1a) and wire it into `CompensationController` as the default
path (D1b). The controller no longer selects an in-process adapter for normal or
simulated operations.

### Runner contract

- The wire protocol identifier is `pentx-compensation-runner/1`. Supported
  execution modes are `subprocess-spawn` and `in-process-explicit`.
- `SubprocessSpawnRunner` is the default. It spawns one isolated Python worker
  per operation (`python -I`), communicates through a bounded JSON protocol,
  and MUST NOT use a shell.
- Requests, responses, stderr, JSON depth, item count, and string length MUST be
  bounded. Non-finite numbers, non-JSON values, malformed envelopes, wrong
  protocol identifiers, and oversized payloads MUST fail closed.
- Request and response payloads MUST pass the existing secret scanner; a
  secret-like value or an unavailable scanner fails the operation.
- Adapters MUST be addressed by allowlist name mapped to
  `module:CallableClass`. Default allowlist: `{"noop":
  "compensation:NoOpCompensationAdapter"}`. Empty or malformed allowlists and
  invalid import paths MUST be rejected. Adapter import paths MUST be existing
  directories and are bounded in count.
- The worker environment MUST be reduced to a safe allowlist and Python UTF-8 /
  no-bytecode settings. Shell execution and inherited runtime secrets MUST NOT
  be exposed.
- Timeouts MUST terminate, then kill if needed, and reap the worker. Cancellation
  via an optional `cancel_event` MUST stop the worker and raise a typed
  cancellation failure. Audit records MUST report timeout/cancel/termination,
  kill, and reap status without payloads.
- A worker crash, unavailable spawn capability, unlisted adapter, protocol
  violation, or timeout MUST raise a typed `CompensationFailed` subclass. It
  MUST NOT fall back to another execution mode.
- `InProcessCompensationRunner` exists only for explicit diagnostic opt-in via
  `build_compensation_runner(mode="in-process-explicit",
  allow_in_process=True)`. Missing opt-in, unsupported modes, or unavailable
  subprocess capabilities raise explicit fail-closed errors.

### Controller wiring

- `CompensationController` constructs a `SubprocessSpawnRunner` by default with
  no default adapter. Callers configure `adapter_name`, `adapter_allowlist`,
  `adapter_import_paths`, `runner_mode`, `allow_in_process`, or inject an
  explicit `runner`. Invalid runner configuration fails during construction.
- `adapter` and `runner` are mutually exclusive when constructing a controller.
  An `adapter` string selects an allowlisted name; an adapter object remains an
  explicit compatibility path using the existing bounded-thread bridge and MUST
  be traced as `execution_mode="in-process-explicit"`,
  `explicit_opt_in=true`, `fallback_used=false`.
- Simulation MUST always route `capture`, `restore`, and `verify` to the
  allowlisted `noop` adapter through the configured runner, even when a real
  adapter object or name is configured. An unavailable runner MUST fail the
  simulation without invoking the real adapter and without setting
  `fallback_used`.
- Real operations with no adapter and no runner default MUST fail closed before
  action execution with `adapter_missing`. Adapter objects are never implicitly
  converted into allowlist names or passed into a spawned worker.
- Runner failures MUST map to existing compensation failures:
  timeout -> `CompensationTimeoutError`; cancellation, unavailability, protocol
  errors, adapter errors, and worker failures -> `CompensationExecutionError`
  with the runner reason code preserved.
- `CompensationResult` and journal `after` events MUST carry
  `execution_mode`, `explicit_opt_in`, and `fallback_used`. These records MUST
  NOT contain adapter payloads, snapshots, target secrets, or exception dumps.
- Real capture failure MUST prevent the action from running; real restore or
  verification failure MUST remain fail-closed with branch blocking/suspension
  and notification per ADR-0004. Simulation failure does not suspend the branch
  but MUST still report failure with no fallback.

### Implementation status

D1a (runner module and contract tests) is merged into `main` via PR #66
(`517f34b`). D1b (controller wiring, trace fields, simulation routing, and
integration tests) is merged into `main` via PR #67 (`9f55d68`). D1 is complete
and governed by this ADR.

## Consequences

### Positive

- A stuck or crashed compensation adapter can no longer block the runtime in an
  unkillable daemon thread; the worker is bounded, terminated, and reaped.
- Simulation exercises the same runner boundary as real execution using only
  the allowlisted `noop` adapter.
- Adapter loading is explicit and allowlisted, with bounded protocol data,
  secret scanning, and no shell.
- Results and journal events make execution mode, explicit opt-in, and absence
  of fallback auditable.
- Existing callers that inject adapter objects continue to work with explicit
  in-process traces.

### Negative

- Each operation spawns a Python process, adding startup latency compared with
  an in-process adapter call.
- Some existing adapter objects are not JSON-serializable or importable by
  reference and must still use the explicit in-process compatibility path.
- More explicit configuration is required before a real compensation adapter
  can run in a worker.
- Audit output gains three trace fields in results and journal `after` events.

### Risks

- **Allowlisted adapter is still untrusted code.** The worker runs with the same
  OS user privileges; it is not a container or cgroup sandbox and can still
  perform filesystem or network side effects permitted to that user. Mitigation:
  the allowlist defaults to `noop`, operators MUST allowlist only reviewed
  adapters, and stronger container isolation remains D5/E3 work.
- **Worker side effect before kill.** Termination bounds runtime but cannot undo
  an effect already started by a malicious or buggy adapter. Mitigation:
  bounded timeout, cancellation, termination/kill/reap, fail-closed branch
  suspension, and verification after restore.
- **Compatibility path weakens isolation if used casually.** Adapter objects run
  in-process. Mitigation: traces mark `in-process-explicit` and
  `explicit_opt_in=true`; imported production adapters SHOULD use allowlisted
  subprocess execution.
- **Simulation availability depends on spawning Python.** A restricted or
  broken environment now fails simulation instead of using an in-process no-op.
  Mitigation: capability detection, explicit `runner_unavailable` reason code,
  and no silent fallback.
- **Secret scanner false positives/negatives.** Conservative scanning could
  reject legitimate results, while unknown secret formats could pass. Mitigation:
  the scanner fails closed when unavailable, payloads are not persisted in
  traces, and adapters MUST avoid returning sensitive data.

## Security and operational impact

- Threat model impact: closes the unkillable daemon-thread gap (R-21), removes
  implicit in-process simulation, bounds adapter serialization, restricts
  adapter loading to an allowlist, and prevents silent fallback from subprocess
  to in-process execution. It does not claim OS-level sandboxing.
- Failure mode and fail-closed behavior: unavailable runner, missing opt-in,
  unlisted adapter, invalid configuration, protocol error, timeout,
  cancellation, worker crash, or secret detection fails the operation
  explicitly. For real execution the branch remains blocked and is suspended
  per ADR-0004; simulation fails without invoking the real adapter or action.
- Operator-visible changes: `CompensationResult.to_dict()` and journal `after`
  details include `execution_mode`, `explicit_opt_in`, and `fallback_used`.
  Simulation requires a working Python worker with the default `noop` adapter.
  Existing explicit adapter-object injection remains supported; combining
  `adapter` and `runner` is rejected. No new on-disk configuration file is
  introduced in this increment; allowlists and import paths are supplied by the
  caller/configuration layer.
- Migration and rollback: callers moving to subprocess execution register a
  trusted `module:Class` reference in `adapter_allowlist` and select its name.
  Rollback of D1b wiring restores the prior controller path while leaving the
  additive runner module available; traces are additive and existing result
  consumers that ignore unknown keys remain compatible.

## Compliance tests

Implementation tests MUST cover:

- Runner protocol bounds, allowlist validation, safe environment, secret
  rejection, non-finite/invalid JSON rejection, timeout, cancellation,
  terminate/kill/reap, worker crash, protocol errors, and explicit in-process
  opt-in in `agent/skills/pentx/scripts/tests/test_compensation_runner.py`.
- Termux spawn smoke behavior in
  `agent/skills/pentx/scripts/tests/test_compensation_runner_termux_smoke.py`.
- Controller fail-closed configuration, default subprocess simulation through
  `noop`, simulation overriding a configured real adapter, allowlisted real
  adapter execution and unlisted-adapter rejection, unavailable runner without
  fallback, runner error mapping, execution traces without payload/secrets, and
  pre-cancellation without spawning in
  `agent/skills/pentx/scripts/tests/test_compensation.py`.
- Additive trace fields in `CompensationResult.to_dict()` and journal `after`
  events, plus unchanged fail-closed branch blocking/suspension behavior.
- Documentation consistency via
  `agent/skills/pentx/scripts/tests/test_docs_consistency.py`.

## Links

- [ADR-0004](0004-destruction-tiers-and-branch-suspension.md)
- [ADR-0013](0013-runtime-contracts.md)
- [Architecture](../design/architecture.md)
- [Interfaces](../design/interfaces.md)
- [French summary](../plan/adr-0014-summary.md)
- [Plan](../plan/README.md)
- Code: `scripts/lib/compensation_runner.py`,
  `scripts/lib/compensation.py`
- Tests: `scripts/tests/test_compensation_runner.py`,
  `scripts/tests/test_compensation_runner_termux_smoke.py`,
  `scripts/tests/test_compensation.py`
