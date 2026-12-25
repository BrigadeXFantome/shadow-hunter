# ADR-0004 — Destruction tiers and branch suspension

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current runtime uses hard-deny action classes (`DOS`, `DATA_DESTRUCTION`,
`SUPPLY_CHAIN`) and lets a broad plan approval or an override authorize them.
There is no distinction between reversible state changes and irreversible
destruction, no compensation plan, no signed time window, and no way to pause
only the risky branch.

The agent must be able to validate impact safely, while making irreversibility
exceptional and explicit.

## Decision drivers

- Prefer reversible validation.
- Make destructive authority narrow, time-bounded, and auditable.
- Support ephemeral labs without broad destructive authorization.
- Avoid stopping unrelated mission work.
- Keep the operator in control of strategic risk.

## Considered options

1. **Hard deny with human override.** Current model. Opaque, broad, and prone to
   accidental authorization.
2. **Per-action approval for every state change.** Safe but impractical.
3. **Tiered actions plus signed windows and ephemeral attestation.** Chosen.
4. **No destructive actions at all.** Safe but prevents some authorized lab
   validations.

## Decision outcome

Every action profile MUST declare a tier:

| Tier | Meaning | Examples | Authorization |
|---|---|---|---|
| 0 | Passive observation | DNS lookup, HTTP `GET` of public page | Mandate + budget |
| 1 | Reversible active validation | Port scan, safe HTTP probe, read-only enumeration | Mandate + budget |
| 2 | State-changing but reversible | Creating a test account, modifying a test object with compensation | Mandate + approval + compensation plan |
| 3 | Destructive or irreversible | Data deletion, persistence, destructive write | Two signals or signed window + compensation |

Rules:

- Tier 3 MUST require **two signals**:
  1. an `ephemeral: true` root in the signed mandate; and
  2. a machine attestation (label/tag) or network attestation (TXT/header).
- Alternatively, Tier 3 MAY execute inside a **signed window** issued by the
  operator for a specific target set, theme, and time range. The window is
  single-use and bound to the mandate nonce.
- A Tier 3 action authorized by the ephemeral path is labeled
  `Auto-Approved-Ephemeral` and records both attestations.
- A destructive action MUST have a compensation plan when the target state can be
  restored. If no compensation is possible, the action is Tier 3 and requires
  the strongest authorization path.
- Multiple destructive actions MUST be requested as a **DestructiveBatchRequest**
  grouped by theme and target. Batching prevents approval fatigue and makes the
  blast radius explicit.
- If the safety check is incomplete, the action MUST fall back to
  **simulation** or **suspension**, never to execution.
- **Branch suspension** occurs on:
  - scope extension;
  - tier increase;
  - 80% budget consumption;
  - a destructive batch request;
  - a mandate or policy change.
  Only the affected branch suspends; other branches may continue. The mission
  MUST NOT be stopped as a side effect.
- Break-glass is a signed, time-bounded operator action. It is always logged and
  visible in the dashboard. It cannot be triggered by the agent itself.

## Consequences

### Positive

- Destructive authority is narrow, explicit, and time-bounded.
- Reversible validation becomes the default.
- A risky branch cannot silently contaminate the rest of the mission.
- Ephemeral labs remain usable with strong evidence.

### Negative

- More metadata on action profiles and more operator interactions for Tier 2/3.
- Signed windows require an operator workflow and secure storage.
- Compensation plans are additional work and can fail.

### Risks

- **Attestation spoofing** could authorize Tier 3 on production. Mitigation: two
  independent signals, mandate binding, and audit.
- **Compensation failure** could leave state changed. Mitigation: verify
  compensation, record failure, and notify the operator immediately.
- **Suspension fatigue** could cause operators to auto-approve. Mitigation:
  batch requests, show blast radius, and require explicit decisions.

## Security and operational impact

- Failure mode: missing attestation, missing window, missing compensation, or
  failed verification → deny/simulate/suspend.
- The report MUST distinguish `Executed`, `Compensated`, `Simulated`,
  `Suspended`, and `Denied`.
- The dashboard color code is: blue = active, yellow = contextual, red =
  ephemeral/Tier 3 risk.

## Compliance tests

- A Tier 3 action without two signals denies.
- A Tier 3 action with two signals executes and is labeled
  `Auto-Approved-Ephemeral`.
- A signed window allows only the declared target/theme/time and denies replay.
- A Tier 2 action without a compensation plan denies.
- A destructive batch suspends the branch and leaves other branches running.
- A failed compensation is reported and the mission state is preserved.
- Simulation never invokes a destructive tool.

## Links

- [`../design/destruction.md`](../design/destruction.md)
- ADR-0001, ADR-0002, ADR-0003, ADR-0009, ADR-0010
- Code: `risk_gate.py`, `execution_policy.py`, `phase_exploit.py`,
  `scripts/lib/destruction_policy.py`, `scripts/lib/destructive_window.py`,
  `scripts/lib/destructive_gate.py`, `scripts/lib/compensation.py`
- Tests: `test_risk_gate.py`, `test_execution_policy.py`,
  `scripts/tests/test_destruction_policy.py`
