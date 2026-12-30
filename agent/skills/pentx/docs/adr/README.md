# Architecture Decision Records

Accepted decisions for the Pentx Autonomy program. ADRs are immutable: a
decision is changed by a new superseding ADR, not by editing history.

## Index

| ADR | Decision | Status | French summary |
|---|---|---|---|
| [0001](0001-mandate-and-authorization.md) | Mandate and authorization envelope | Accepted | [Résumé](../plan/adr-0001-summary.md) |
| [0002](0002-scope-resolver-dns-pinning.md) | Scope resolver, ephemeral attestation, DNS pinning | Accepted | [Résumé](../plan/adr-0002-summary.md) |
| [0003](0003-risk-budget-and-adaptive-noise.md) | Risk budget and adaptive noise | Accepted | [Résumé](../plan/adr-0003-summary.md) |
| [0004](0004-destruction-tiers-and-branch-suspension.md) | Destruction tiers and branch suspension | Accepted | [Résumé](../plan/adr-0004-summary.md) |
| [0005](0005-asset-graph-and-event-sourcing.md) | Dynamic asset graph and event sourcing | Accepted | [Résumé](../plan/adr-0005-summary.md) |
| [0006](0006-dynamic-cost-and-planner.md) | Dynamic cost and risk-aware planner | Accepted | [Résumé](../plan/adr-0006-summary.md) |
| [0007](0007-confidence-model.md) | Confidence model | Accepted | [Résumé](../plan/adr-0007-summary.md) |
| [0008](0008-business-impact-and-cost-models.md) | Business impact and cost models | Accepted | [Résumé](../plan/adr-0008-summary.md) |
| [0009](0009-autonomy-modes-and-operator-ux.md) | Autonomy modes and operator UX | Accepted | [Résumé](../plan/adr-0009-summary.md) |
| [0010](0010-evidence-integrity-and-reporting.md) | Evidence integrity and reporting | Accepted | [Résumé](../plan/adr-0010-summary.md) |
| [0011](0011-storage-persistence-and-recovery.md) | Storage, persistence, and recovery | Accepted | [Résumé](../plan/adr-0011-summary.md) |
| [0012](0012-performance-and-benchmark-policy.md) | Performance and benchmark policy | Accepted | [Résumé](../plan/adr-0012-summary.md) |
| [0013](0013-runtime-contracts.md) | Shared runtime contracts for commands and observation | Accepted | [Résumé](../plan/adr-0013-summary.md) |
| [0014](0014-compensation-runner-isolation.md) | Bounded fail-closed compensation runner and controller wiring | Accepted | [Résumé](../plan/adr-0014-summary.md) |
| [0015](0015-storage-retention-compaction-and-config.md) | Storage retention, compaction, and configuration contract | Accepted | [Résumé](../plan/adr-0015-summary.md) |
| [0016](0016-evidence-artifact-write-integrity-and-poc-refresh.md) | Evidence artifact write verification and idempotent PoC refresh | Accepted | [Résumé](../plan/adr-0016-summary.md) |
| [0017](0017-findings-schema-v3-engagement-mode-and-evidence-audit.md) | Findings schema v3, engagement mode propagation, and evidence audit journal | Accepted | [Résumé](../plan/adr-0017-summary.md) |

## Status meanings

- **Proposed** — under discussion; do not implement as normative.
- **Accepted** — binding for implementation and review.
- **Superseded** — replaced by a newer ADR; kept for history.
- **Deprecated** — no longer recommended, but not replaced.

## Adding an ADR

1. Copy [`template.md`](template.md) to `NNNN-short-title.md`.
2. Fill every section, including Positive, Negative, and Risks consequences.
3. Link the ADR from this index and add a French summary in `../plan/`.
4. Update the relevant design and sprint documents.
5. Open a PR; security-sensitive decisions require explicit security review.

## Conventions

- One decision per ADR.
- Use normative language (`MUST`, `MUST NOT`, `SHOULD`, `MAY`).
- Describe the failure mode and the fail-closed behavior.
- Include compliance tests; an ADR without tests is not implemented.
- Use relative links.
