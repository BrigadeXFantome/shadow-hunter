# Contributing to Projet-Shadow

This repository is a monorepo of Pi skills. The Pentx Autonomy program lives in
`agent/skills/pentx/`.

## Read first

- [Documentation index](agent/skills/pentx/docs/README.md)
- [Vision and non-goals](agent/skills/pentx/docs/VISION.md)
- [Architecture Decision Records](agent/skills/pentx/docs/adr/README.md)
- [Contributor workflow](agent/skills/pentx/docs/dev/contributing.md)
- [Coding standards](agent/skills/pentx/docs/dev/coding-standards.md)
- [Testing](agent/skills/pentx/docs/dev/testing.md)
- [Security review](agent/skills/pentx/docs/dev/security-review.md)

## Branch model

- `main` is the single active integration branch.
- Create a short-lived branch from `main`: `feat/{description}`,
  `fix/{description}`, or `chore/{description}`.
- Open a PR into `main`; merge only after CI is green and review is complete.
- Legacy program/sprint branches (`feat/pentx-autonomy`, `feat/s*`) are kept for
  history only and are not PR targets.
- Do not push directly to `main`.

## Commits

Use Conventional Commits, for example:

```text
docs(pentx): add mandate and scope ADRs
feat(scope): enforce active roots
fix(security): reject replayed approvals
```

One logical change per commit. Include tests and documentation in the same PR.
Never commit secrets, credentials, session data, or generated output.

## Before opening a PR

From `agent/skills/pentx/scripts`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -q
python3 benchmark_planner.py
python3 pentx.py --list-skill-packs
```

CI runs these checks and more on Python 3.11–3.14. A PR is mergeable only when CI
is green and the security-sensitive modules have review.

## Security and authorization

Pentx is for authorized targets only. Changes that affect scope, mandate,
approvals, budgets, destruction, evidence, storage, or reporting require an ADR
and a security review. See [SECURITY.md](SECURITY.md).

## Documentation

- Add an ADR for architecture, security, interface, or dependency decisions.
- Add a French summary for every ADR.
- Update the design document and `docs/plan/status.md`.
- Keep links relative and valid.
