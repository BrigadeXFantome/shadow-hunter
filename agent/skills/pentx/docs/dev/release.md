# Release

## Versioning

- Skill version follows semantic versioning.
- The report and schemas include `schema_version`.
- ADR status changes are recorded; superseded ADRs remain in history.
- Changelog follows Keep a Changelog in `../../CHANGELOG.md`.

## Gates

| Gate | Required |
|---|---|
| Phase 0 docs | Docs reviewed; links/schemas valid; PR merged into program branch |
| S0 | Safety invariants tested; CI green; baseline performance; program → `main`; tag `pentx-autonomy-s0` |
| S3 | Tiers/windows/compensation/suspension; program → `main`; tag `pentx-autonomy-s3` |
| S5 | Business impact, dashboard, exec summary, honest docs; program → `main`; tag `pentx-autonomy-s5` |

## Release checklist

- [ ] CI green on Python 3.11–3.14.
- [ ] Lint/typecheck/security/coverage/benchmarks.
- [ ] Termux benchmark recorded.
- [ ] Changelog updated.
- [ ] README/SKILL claims match implemented behavior.
- [ ] ADRs and design docs updated.
- [ ] Migration notes for CLI/API changes.
- [ ] No secrets or target data in artifacts.
- [ ] Tag created and pushed.
- [ ] Release notes include known limitations.

## Deprecation

- Announce the deprecation in the changelog and CLI warning.
- Keep the old path for one sprint if safe.
- Remove only with a test proving the new path and a documented migration.
- Security bypasses are removed immediately, not deprecated.

## Feature flags

- Risky behavior may be gated by config flags with safe defaults.
- Both paths need tests.
- Flags are removed after validation; they are not permanent API.
- A flag must never disable a safety invariant.

## Rollback

- Revert the merge commit or deploy the previous tag.
- Restore the last valid graph snapshot and replay the journal.
- Never edit the WAL/ledger to hide corruption.
