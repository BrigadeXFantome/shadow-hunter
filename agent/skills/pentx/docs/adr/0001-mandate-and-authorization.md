# ADR-0001 — Mandate and authorization envelope

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current runtime treats a plan approval as authorization for the whole
mission. Expiry, scope, safe mode, approval use counts, and ledger integrity are
described as "audit signals, never vetoes". This creates an authorization
envelope that cannot be verified, bounded, or replayed. It also makes approval
replay and scope drift possible.

The agent needs a verifiable answer to four questions before every action:

1. Is this mission authorized?
2. Is this target in scope?
3. Is this action within the authorized tiers and budget?
4. Is this specific approval still valid and unused?

A human plan approval is a strategic decision, not a signature over an unbounded
action stream.

## Decision drivers

- Fail-closed authorization.
- Operator strategic control without per-action friction.
- Replay resistance and auditability.
- Compatibility with Termux and local keys.
- Testable without network services.

## Considered options

1. **Plan approval as blanket authorization.** Current model. Simple, but
   unbounded, replayable, and impossible to validate at each gate.
2. **Per-action human approval.** Safe but unusable at scale and contrary to
   Co-Pilot tactility.
3. **Signed mandate plus versioned approval ledger.** Bounded authorization,
   local verification, tactical autonomy. Chosen.
4. **OAuth/OIDC delegation service.** Strong, but adds a network dependency and
   operational complexity that does not fit Termux-first missions.

## Decision outcome

Every mission MUST have a signed **Mandate**. The mandate is canonical JSON
signed with HMAC-SHA256 using a local key stored with `0600` permissions (for
example `~/.pentx/mandate.key`). The gate MUST verify the signature on every
decision, not only at mission start.

The mandate MUST contain at least:

```json
{
  "schema_version": "1.0",
  "mandate_id": "mnd_...",
  "mission_id": "msn_...",
  "operator": "operator-id",
  "goal": "authorized objective",
  "scope_roots": [
    {"value": "app.example.test", "mode": "active"},
    {"value": "lab.example.test", "mode": "active", "ephemeral": true}
  ],
  "tier_limits": {"max_tier": 2, "destructive_window": null},
  "budget": {"requests": 5000, "concurrency": 4, "detection_score_max": 0.7},
  "issued_at": "2026-12-15T00:00:00Z",
  "expires_at": "2026-12-15T08:00:00Z",
  "nonce": "random-128-bit",
  "policy_version": "gate-policy-1.0",
  "policy_hash": "sha256:...",
  "plan_hash": "sha256:...",
  "signature": "hmac-sha256:..."
}
```

Rules:

- `plan_hash` is an **audit reference only**. It MUST NOT authorize actions by
  itself; approval does not bind the agent to the approved plan.
- `policy_hash` binds the decision to the policy version. A policy change
  invalidates cached gate decisions.
- `expires_at`, `nonce`, and `mandate_id` MUST be checked for every decision.
- The scope roots in the mandate are authoritative; CLI scope flags may narrow
  but MUST NOT broaden them without a new signed mandate or a logged
  authorization event.
- Approvals are stored in a versioned ledger (`v1` today, `v2` after Sprint 1).
  Each entry contains `approval_id`, `mandate_id`, `action_fingerprint`,
  `decision`, `issued_at`, `expires_at`, `use_limit`, `used_count`, `revoked_at`,
  `prev_hash`, and `hash`.
- An approval MUST be single-use unless the mandate explicitly grants a use
  limit. Replay, expiry, revocation, or hash-chain corruption MUST deny.
- Approval scope MUST be the intersection of the mandate scope, the approved
  request, and the current policy. An approval cannot widen scope.
- Key material MUST never be logged. Losing the key invalidates the mandate; the
  operator must issue a new one.
- Optional signed fields MAY carry `scope_exclusions`, `autonomy`, `context`,
  and the applied `amendments` history. Exclusions only narrow scope.
- Mandate evolution MUST use signed amendments: each applied amendment
  re-issues the mandate with a fresh nonce and appends its decision and diff to
  the signed history. Operator approval is required in Co-Pilot and for any
  out-of-root extension, exclusion, or unbounded change. Auto-Pilot may
  auto-apply only the bounded cases enabled by `autonomy.auto_approval`
  (in-root scope extension, tier bounded to 0–3, budget increase within 20 %).
- A missing mandate MUST deny (`awaiting_mandate`). The only explicit absence
  mode is `--gate-absent`, which is mutually exclusive with `--mandate` and
  labels decisions `GateAbsent`; no legacy flag may silently bypass the mandate.
- Asymmetric signatures (Ed25519) MAY be added later for multi-party mandates;
  HMAC is the required baseline.

## Consequences

### Positive

- The gate can prove authorization locally for every action.
- Approval replay, expiry, and tampering become detectable and blocking.
- Strategic plan approval no longer grants unbounded destructive authority.
- The audit trail links mandate, policy, approval, and action.

### Negative

- Operators must create and manage a key and a mandate.
- Existing `--approve-plan` flows need a compatibility path and migration.
- Every gate now performs canonicalization and signature verification; this must
  stay within the performance budget.

### Risks

- **Key loss** blocks missions. Mitigation: explicit `pentx mandate init` and a
  runbook; no automatic key regeneration under the same mandate.
- **Clock skew** could expire valid mandates. Mitigation: UTC timestamps, a
  documented skew allowance, and a clear fail-closed error.
- **Migration bypass** could preserve the old behavior behind a flag.
  Mitigation: the legacy path is removed at the Sprint 1 gate; tests assert no
  bypass.

## Security and operational impact

- Failure mode: missing, malformed, expired, or tampered mandate → deny.
- The approval API MUST require authentication; see ADR-0009 and S0-3.
- The ledger MUST be written atomically and hash-chained; see ADR-0011.
- Operators get a clear `awaiting_mandate` / `mandate_invalid` state instead of a
  silent allow.

## Compliance tests

- A valid mandate allows an in-scope, in-tier, in-budget action.
- A missing or malformed signature denies.
- An expired mandate denies.
- A replayed approval denies on the second use.
- A tampered ledger entry denies and reports `Integrity-Error`.
- A policy hash change invalidates cached decisions.
- A mandate scope cannot be widened by CLI flags.
- A missing mandate denies in `awaiting_mandate`; legacy bypass flags are
  ignored; `--gate-absent` is explicit and audited with label `GateAbsent`.
- An amendment is refused without operator approval unless Auto-Pilot's bounded
  auto-approval policy allows it; an applied amendment re-signs with a fresh
  nonce and records its diff in signed history.
- The key file has `0600` permissions and is never logged.

## Links

- [`../design/mandate.md`](../design/mandate.md)
- [`../design/state-machines.md`](../design/state-machines.md)
- ADR-0002, ADR-0004, ADR-0009, ADR-0011
- Code: `scripts/lib/mandate.py`, `mandate_wizard.py`, `mandate_evolution.py`,
  `approvals.py`, `risk_gate.py`, `mission.py`, `pentx.py`
- Tests: `scripts/tests/test_mandate.py`, `test_mandate_wizard.py`,
  `test_mandate_evolution.py`, `test_mandate_gate_integration.py`,
  `test_approvals.py`
