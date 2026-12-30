## Summary

<!-- What changed and why? Link the backlog ID and ADR. -->

- Backlog ID:
- ADR:
- Sprint:

## Risk and safety

<!-- Security-sensitive modules: mandate, scope_resolver, risk_gate, destruction_policy, action_journal, approval_api. -->

- [ ] No scope/mandate/budget/evidence invariant is weakened.
- [ ] No secret, token, key, cookie, or target credential is logged or committed.
- [ ] Degraded/fallback paths preserve all safety checks.
- [ ] The change is fail-closed on error.

## Tests

<!-- Commands run and results. -->

```bash
```

- [ ] Unit tests
- [ ] Security invariant tests
- [ ] Crash/recovery tests (if storage changed)
- [ ] Performance benchmark (if critical path changed)
- [ ] CI green on Python 3.11–3.14

## Documentation

- [ ] ADR added/updated (if architecture/security/dependency changed)
- [ ] French summary added (if new ADR)
- [ ] Design/plan/status updated
- [ ] Links valid
- [ ] Claims/status checked against runtime/benchmark constants (D6 guardrail)

## Rollback

<!-- How to revert safely; migration notes. -->

## Checklist

- [ ] Branch is a short-lived `feat/`, `fix/`, or `chore/` branch targeting `main`.
- [ ] No direct push to `main`.
- [ ] Security review requested for critical modules.
- [ ] Changelog updated.
