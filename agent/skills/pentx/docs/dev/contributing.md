# Contributing

## Branch model

- `main` is the single active integration branch.
- Create a short-lived branch from `main`: `feat/{description}`,
  `fix/{description}`, or `chore/{description}` (for example
  `chore/option-a-docs-packaging-hygiene`).
- Open a PR into `main`; merge only after CI is green and review is complete.
- Legacy program/sprint branches (`feat/pentx-autonomy`, `feat/s*`) are kept for
  history only and are not PR targets.
- Do not push directly to `main` or force-push shared branches.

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

- CI must be green on Python 3.11–3.14 for pull requests into `main`.
- Security-sensitive modules require explicit review:
  `mandate`, `scope_resolver`, `risk_gate`, `destruction_policy`,
  `action_journal`, `approval_api`.
- Squash merge; delete the branch after merge.
- No force-push to `main`.

## Documentation

- Add an ADR for architecture, security, public interface, or dependency
  decisions.
- Update the design document and the sprint plan/backlog.
- Add a French summary for every new ADR.
- Update `docs/plan/status.md` at the end of each merged lot.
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
