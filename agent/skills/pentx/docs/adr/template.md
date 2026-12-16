# ADR-XXXX — Title

- **Status:** Proposed | Accepted | Superseded by ADR-YYYY | Deprecated
- **Date:** YYYY-MM-DD
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** ADR-YYYY (optional)
- **Superseded by:** ADR-YYYY (optional)

## Context and problem statement

Describe the forces, current behavior, and the safety or architecture problem.
Show the failure mode, not just the missing feature.

## Decision drivers

- Safety invariant
- Operator control
- Performance target
- Compatibility / migration
- Testability

## Considered options

1. Option A — summary, pros, cons.
2. Option B — summary, pros, cons.
3. Option C — summary, pros, cons.

## Decision outcome

State the chosen option in one paragraph, then list the binding rules. Use
`MUST`, `MUST NOT`, `SHOULD`, and `MAY` deliberately.

## Consequences

### Positive

- What becomes safer, simpler, or faster.

### Negative

- What becomes more expensive, slower, or less flexible.

### Risks

- What could go wrong, how it is detected, and the mitigation.

## Security and operational impact

- Threat model impact.
- Failure mode and fail-closed behavior.
- Operator-visible changes.
- Migration and rollback.

## Compliance tests

List the tests that must exist before the decision is considered implemented.
Prefer invariant names over file names, then map to planned test files.

## Links

- Related ADRs
- Design documents
- Code modules
- Issues / PRs
