# Changelog

All notable changes to the Pentx skill are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic versioning.

## [Unreleased]

### Added

- Pentx Autonomy documentation under `docs/`: vision, glossary, 12 ADRs, design
  documents, sprint plans, runbooks, engineering rules, JSON schemas, and Mermaid
  diagrams.
- French operator-facing plan and ADR summaries.
- Root contribution and security policies, PR template, and CODEOWNERS.

### Changed

- Documentation now defines the normative target doctrine: Mandate + Risk Budget
  + Delta, Co-Pilot default, fail-closed scope, two-signal ephemeral Tier 3,
  evidence-backed reporting, and bounded performance.
- CI will run on the `feat/pentx-autonomy` program branch.

### Security

- Documents the remediation plan for advisory scope, approval replay, ledger
  integrity, unauthenticated API, unverified findings, and secret leakage.

### Notes

- Phase 0 changes documentation only; runtime behavior is unchanged.
- Sprint 0 (safety foundations) starts after this documentation is merged into
  `feat/pentx-autonomy`.
