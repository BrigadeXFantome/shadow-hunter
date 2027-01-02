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
| [0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md) | D5 post-D4 architecture framework, decision and performance matrix | Accepted | [Résumé](../plan/adr-0018-summary.md) |
| [0019](0019-versioned-evolving-scope-and-scope-propose.md) | Versioned evolving scope and `scope.propose` | Accepted | [Résumé](../plan/adr-0019-summary.md) |
| [0020](0020-mandatory-traffic-proxy-and-replayable-evidence.md) | Mandatory traffic proxy and replayable network evidence | Accepted | [Résumé](../plan/adr-0020-summary.md) |
| [0021](0021-sandboxed-shell-kali-execution-contract.md) | Sandboxed shell and Kali execution contract | Accepted | [Résumé](../plan/adr-0021-summary.md) |
| [0022](0022-two-stage-dynamic-tools-skills-mcp-promotion.md) | Two-stage dynamic tools, skills, and MCP promotion | Proposed | [Résumé](../plan/adr-0022-summary.md) |
| [0023](0023-persistent-event-driven-planner.md) | Persistent event-driven planner state | Proposed | [Résumé](../plan/adr-0023-summary.md) |
| [0024](0024-bounded-hierarchical-orchestration.md) | Bounded hierarchical orchestration | Proposed | [Résumé](../plan/adr-0024-summary.md) |
| [0025](0025-adaptive-execution-profiles.md) | Adaptive execution profiles and bounded local tool launch | Accepted | [Résumé](../plan/adr-0025-summary.md) |
| [0026](0026-projet-shadow-rename-and-runtime-identifiers.md) | Projet-Shadow brand rename with stable pentx runtime identifiers | Accepted | [Résumé](../plan/adr-0026-summary.md) |
| [0027](0027-modular-monorepo-in-place.md) | Modular monorepo in place for Projet-Shadow | Accepted | [Résumé](../plan/adr-0027-summary.md) |

ADR-0022 (E3b), ADR-0023 (E1), and ADR-0024 (E4) remain **Proposed** and are
not implemented; their implementation is deferred.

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
