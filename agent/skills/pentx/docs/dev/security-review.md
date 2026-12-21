# Security review

Use this checklist for any PR touching authorization, scope, budget,
destruction, evidence, storage, reporting, or the approval API.

## Invariants

- [ ] No active action outside an active scope root.
- [ ] No Tier 3 without two signals or a signed window.
- [ ] No `Confirmed` finding without a replayable artifact.
- [ ] No approval mutation without a valid token.
- [ ] No secret in logs, graph, journal, snapshot, or report.
- [ ] No execution after `Integrity-Error`.
- [ ] No scope expansion without an operator-visible event.
- [ ] No safety bypass in `degraded` mode.
- [ ] No unbounded cache or retry loop.
- [ ] No `shell=True` or unvalidated subprocess arguments.

## Mandate and approvals

- [ ] Signature verified at every gate, not only at start.
- [ ] `expires_at`, `nonce`, `policy_hash`, `plan_hash` semantics correct.
- [ ] Approvals are single-use, TTL-bound, revocation-aware, hash-chained.
- [ ] A broad approval cannot widen scope or tier.
- [ ] Key/token files are `0600` and never logged.

## Scope

- [ ] IDNA/IPv4/IPv6 normalization tested.
- [ ] CNAME/CDN/shared-IP behavior tested.
- [ ] Metadata/link-local/loopback exclusions.
- [ ] DNS pinning and re-check before execution.
- [ ] Ephemeral two-signal attestation.

## Budget and destruction

- [ ] Concurrent reservations cannot overspend.
- [ ] Detection score changes behavior and is versioned.
- [ ] Circuit breaker/cooldown.
- [ ] Compensation plan and verification.
- [ ] Branch suspension is local, not mission-wide.
- [ ] Simulation never invokes a destructive tool.

## Evidence and reporting

- [ ] Evidence artifact, hash, tool/version, command, target, timestamp.
- [ ] Status labels preserved.
- [ ] Redaction before persistence and rendering.
- [ ] HTML escaping.
- [ ] No raw tool output in executable markup.
- [ ] Final secret scan.

## Storage and recovery

- [ ] WAL/ledger hash chains.
- [ ] Atomic writes, fsync, locks, permissions.
- [ ] Replay idempotence.
- [ ] Truncated tail policy.
- [ ] No silent repair of corruption.

## Tooling

- [ ] `bandit`, `pip-audit`, CodeQL clean or justified.
- [ ] New dependency has an ADR and a security review.
- [ ] No network in unit tests.
- [ ] CI green on Python 3.11–3.14.

## Sign-off

- Reviewer: OpenCode pre-merge review (operator confirmation required in PR #39)
- Date: 2026-12-21
- Scope: S3 destruction, signed windows, destructive batches, compensation,
  extended branch suspension, action-outcome reporting, persistence
- Result: no dangerous execution primitives (`eval`, `exec`, `os.system`,
  `shell=True`, `subprocess`, `pickle`, `yaml.load`) or network calls in the
  reviewed destruction modules; window store uses threading + `fcntl` locking,
  hash chain, and `0600` permissions. Action outcomes are now preserved as
  `Executed`, `Compensated`, `Simulated`, `Suspended`, `Denied`, or
  `Compensation-Failed` in results and reports, separate from finding statuses.
- Residual risks: `compensation._call_with_timeout()` uses a daemon thread, so
  a blocked adapter cannot be killed after timeout and must honor cancellation;
  timeouts still fail closed as `Compensation-Failed` with branch suspension
  (R-21, post-S3 process-isolation hardening).
- Follow-up ADR/issue: R-21 adapter isolation/cancellation hardening; CI remains
  the reference for `ruff`, `mypy`, `bandit`, `pip-audit`, and coverage.
