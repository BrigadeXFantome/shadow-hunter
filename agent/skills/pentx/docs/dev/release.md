# Release

## Versioning

- Skill version follows semantic versioning.
- The report and schemas include `schema_version`.
- ADR status changes are recorded; superseded ADRs remain in history.
- Changelog follows Keep a Changelog in `../../CHANGELOG.md`.

## Gates

| Gate | Required | Status (2026-12-24) |
|---|---|---|
| Phase 0 docs | Docs reviewed; links/schemas valid; PR merged into program branch | Done — PR #7 |
| S0 | Safety invariants tested; CI green; baseline performance; program → `main`; tag `pentx-autonomy-s0` | Done — PR #20 (`a1df4e7`) |
| S3 | Tiers/windows/compensation/suspension; program → `main`; tag `pentx-autonomy-s3` | Done — closure PR #39 (`399d35e`), CodeQL PR #41 (`83dae0e`, 818 tests), sync PR #42 (`88cacd0`), promotion PR #40 (`d08bfbd`) |
| S5 | Business impact, dashboard, exec summary, honest docs; program → `main`; tag `pentx-autonomy-s5` | In progress — S5-1, S5-2, and S5-3 merged into `feat/s5-business-ux` via PR #54 (`15c7347`), #55 (`f2bb154`), and #56 (`c351543`); S5-4 implemented and validated locally on `feat/s5-4-autonomy-notifications` pending review/PR; S5-5 `todo`; only remaining `main` gate |

Sprints S1 (PR #26) and S2 (PR #27–#32) have no separate `main` gate and shipped
in the S3 milestone. Sprints S4a (AssetGraph, closed via PR #47 at `1816fba`)
and S4b (dynamic cost/planner, closed via PR #52 at `7f0b983`) are complete on
`feat/pentx-autonomy`, have no `main` gate, and are not promoted to `main`.
Sprint 5 is in progress: S5-1, S5-2, and S5-3 are merged into
`feat/s5-business-ux` via PR #54, #55, and #56 (`c351543`); S5-4 is implemented
and validated locally on `feat/s5-4-autonomy-notifications` pending review/PR;
S5-5 remains `todo`.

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
