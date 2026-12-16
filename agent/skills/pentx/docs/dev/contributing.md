# Contributing

## Branch model

- Program branch: `feat/pentx-autonomy` (dedicated integration branch).
- Sprint branches: `feat/s0-fondations`, `feat/s1-scope-mandate`,
  `feat/s2-risk-budget`, `feat/s3-destruction`,
  `feat/s4a-asset-graph-core`, `feat/s4b-dynamic-cost-planner`,
  `feat/s5-business-ux`.
- Task branches: `feat/s{N}-{module}-{description}`.
- Test-only doctrine refactor: `test/refactor-doctrine`.
- Hotfix: `fix/pentx-{description}` from the program branch.
- PRs: task → sprint → program branch. Program → `main` only at the S0, S3, S5
  gates.

## Commits

Use Conventional Commits with a scope:

```text
docs(pentx): freeze autonomy architecture, ADRs, and sprint plan
feat(scope): add ephemeral two-signal attestation
fix(security): fail closed on corrupted approval ledger
test(budget): cover concurrent reservations
ci: run tests on pentx autonomy branches
```

Rules:

- One logical change per commit.
- Tests and docs in the same PR.
- No secrets, credentials, session data, `agent/auth.json`, or `agent/trust.json`.
- No generated output or `__pycache__`.
- Reference the ADR/backlog ID in the body.

## Pull requests

Use `.github/PULL_REQUEST_TEMPLATE.md`. A PR must include:

- summary and motivation;
- ADR and backlog ID;
- security/risk impact;
- tests run;
- rollback plan;
- checklist (tests, docs, secrets, performance, compatibility).

Review:

- CI must be green on Python 3.11–3.14, including pull requests into sprint
  branches.
- Security-sensitive modules require explicit review:
  `mandate`, `scope_resolver`, `risk_gate`, `destruction_policy`,
  `action_journal`, `approval_api`.
- Squash merge; delete the branch after merge.
- No force-push to `main` or `feat/pentx-autonomy`.

## Documentation

- Add an ADR for architecture, security, public interface, or dependency
  decisions.
- Update the design document and the sprint plan/backlog.
- Add a French summary for every new ADR.
- Update `docs/plan/status.md` at the end of each sprint.
- Keep relative links valid.

## Tests

- Add tests for the new behavior and the relevant safety invariant.
- Do not delete old doctrine tests silently: rewrite them with an ADR reference.
- Keep tests hermetic; no network or host security tools.
- For a security fix, include a regression test that fails before the fix.

## Security

- Follow [`security-review.md`](security-review.md).
- Never log tokens, keys, cookies, authorization headers, or target credentials.
- Use `0600` for local secrets.
- Fail closed on integrity errors.
- Do not add a runtime dependency without an ADR.
