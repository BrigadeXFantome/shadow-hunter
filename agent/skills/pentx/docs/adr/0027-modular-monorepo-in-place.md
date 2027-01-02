# ADR-0027 — Modular monorepo in place for Projet-Shadow

- **Status:** Accepted
- **Date:** 2027-01-01
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none
- **Related:** ADR-0018, ADR-0026

## Context and problem statement

Projet-Shadow is a single security product whose safety, gate, execution,
evidence, and reporting behavior must evolve together. Its code is currently
concentrated in `agent/skills/pentx`: 83 modules in `scripts/lib`, 93 test
files, and many hard-coded relative paths in tests, CI workflows, and
`CODEOWNERS`. The other 85 skill directories are mostly Markdown content, with
a small number of scripts and vendored third-party components.

The current module graph has 261 internal import edges and six import cycles
involving safety, graph/storage, confidence, execution backends, scope, and
reporting. Existing architecture rules document important boundaries, but they
are not yet enforced as a dependency guard. A global move of `scripts/lib` to a
new package layout was explicitly out of scope of the prior autonomy program.

Splitting the repository now would scatter atomic safety changes across
repositories and multiply CI, versioning, and environment synchronization. A
big-bang package rewrite would mix behavior-preserving moves with a rename and
would invalidate path assumptions across tests, Pi skill discovery, and
`dev-env`. Neither is justified before stable internal contracts exist.

## Decision drivers

- Keep safety and evidence changes atomic across authorization, execution, and
  storage.
- Preserve the installed Pi skill path and current test/CI operability during
  incremental work.
- Make domain boundaries explicit and enforceable without a disruptive move.
- Keep every refactoring step small, behavior-preserving, and reversible.
- Avoid multi-repository synchronization overhead until independent release
  ownership and stable contracts justify it.
- Keep third-party and vendored material distinguishable from first-party code.

## Considered options

1. **Split into multiple repositories now.** Rejected: the product still has a
   single release cadence and tightly coupled safety boundaries; splitting
   would freeze current coupling into cross-repo contracts and increase CI and
   `dev-env` complexity.
2. **Big-bang reorganization into new package directories and new technical
   names.** Rejected: large diff, high breakage risk for Pi skill discovery,
   tests, CI, and state/tooling paths; no safety benefit without enforcement.
3. **Modular monorepo in place, with logical domains, dependency rules, and
   incremental extraction behind compatibility surfaces.** Chosen: keep one
   repository and current physical paths while making boundaries explicit and
   gradually enforceable.

## Decision outcome

- The project MUST remain a **single monorepo** for this program. There is one
  source of truth for first-party runtime code, tests, ADRs, design documents,
  and release workflow.
- The physical path `agent/skills/pentx` MUST remain unchanged during the
  rename and initial modularization phases. Later physical package moves
  require a separate accepted ADR or approved implementation lot with
  compatibility shims and updated tests/CI/ownership.
- The following logical domains are binding for architecture review. They are
  boundaries first, not a mandate to create directories immediately:
  1. **Contracts and platform:** shared immutable runtime contracts,
     configuration, execution context, capabilities, and backend contracts.
  2. **Safety and governance:** mandate, scope, approvals, risk budget/gate,
     destruction policy/window, circuit breaking, autonomy, and compensation
     policy.
  3. **Execution and orchestration:** mission controller, planner, action
     executor, command service, local/container backends, proxy/traffic, and
     compensation execution.
  4. **State, evidence, and knowledge:** asset graph, graph events/loaders,
     findings schema/store, observations, journals, and retention/compaction.
  5. **Reporting and operator UX:** reports, mission reporting, business
     impact, operator CLI/API, and dashboards.
  6. **Legacy, adapters, and third-party:** `phase_*`, `pentx_common`,
     `tool_manager`, `owscan_wrapper`, vendored tools, and bundled upstream
     skills.
- Dependency rules:
  - A lower-level safety or storage invariant MUST NOT be weakened by importing
    execution, reporting, or legacy layers into it; existing documented
    dependency rules in `design/architecture.md` remain binding.
  - Reporting and operator UX MAY read domain APIs but MUST NOT execute actions
    or grant authority.
  - Execution and orchestration MAY call safety, contracts, and state/evidence
    interfaces; it MUST NOT bypass them.
  - Legacy/adapters MAY depend on core domains during migration; core domains
    MUST NOT acquire new dependencies on legacy modules.
  - Third-party/vendored components and bundled external skills MUST be treated
    as leaves with explicit provenance and MUST NOT become core dependencies.
  - New cross-domain dependencies require an explicit interface or an ADR.
    Existing import cycles are recorded debt and MUST NOT increase. Refactoring
    MUST reduce or preserve the cycle count and preserve behavior.
- Modularization MUST NOT add dynamic loading, implicit authority, new runtime
  dependencies, or weaken fail-closed safety behavior. Existing ADR contracts
  (notably ADR-0013, ADR-0018, and ADR-0025) remain unchanged.
- Implementation order is incremental: establish a baseline architecture/import
  guard; introduce narrow contracts and re-export shims; extract leaf modules
  and break cycles one at a time; then separate legacy/adapters and third-party
  material. A future external package or repository extraction requires a new
  decision once contracts and release ownership are stable.

## Consequences

### Positive

- Safety, evidence, and reporting changes can remain atomic in one repository.
- Architecture boundaries become reviewable and eventually enforceable without
  a risky big-bang move.
- Pi skill discovery, CI paths, and `dev-env` remain stable while modularization
  proceeds.
- Third-party and legacy dependencies become visible and can be reduced
  deliberately.

### Negative

- `scripts/lib` remains flat until incremental extraction occurs.
- Contributors must respect logical domain rules before physical package
  boundaries exist.
- Breaking the six existing cycles requires dedicated refactoring PRs and
  compatibility shims.
- Multi-repo flexibility is deferred.

### Risks

- **Boundaries remain documentation only.** Detected by architecture review and
  eventual import-guard tests; mitigation: implementation lots must add a
  baseline guard before moving modules.
- **Refactoring changes behavior.** Detected by full test suite, safety
  invariants, and coverage thresholds; mitigation: behavior-preserving PRs,
  re-export shims, one cycle or leaf module at a time.
- **Third-party code is mistaken for core.** Mitigation: explicit provenance,
  logical isolation, and no core-to-vendor imports.
- **Path churn breaks tests or Pi discovery.** Mitigation: keep current physical
  paths during this program; update path helpers in a dedicated change only.

## Security and operational impact

- **Threat model impact:** none directly; the decision preserves current trust
  boundaries and forbids modularization shortcuts that bypass safety domains.
- **Failure mode and fail-closed behavior:** import disagreements must be
  resolved by narrowing interfaces, not by bypassing gate, mandate, scope,
  evidence, or approval checks.
- **Operator-visible changes:** none at decision time.
- **Migration and rollback:** no runtime or data migration. Each incremental
  refactoring PR must be independently revertible; compatibility shims retain
  existing import surfaces until callers and tests migrate.

## Compliance tests

- Add an architecture/import guard in the implementation program that records
  the six baseline cycles as explicit debt and fails on any new forbidden
  dependency or cycle.
- Each extraction PR passes the full existing test suite and quality gates,
  preserves coverage thresholds (core >= 85 %, safety >= 90 %), and does not
  change runtime behavior unless separately authorized.
- Documentation consistency tests verify this ADR, its French summary, and the
  architecture/design references remain linked.
- Verify `agent/skills/pentx` physical paths, Pi skill discovery, CI
  `working-directory`, and `CODEOWNERS` remain valid until a dedicated move is
  approved.

## Links

- Related ADRs: [ADR-0013](0013-runtime-contracts.md),
  [ADR-0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md),
  [ADR-0025](0025-adaptive-execution-profiles.md),
  [ADR-0026](0026-projet-shadow-rename-and-runtime-identifiers.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md)
- Plan: [status](../plan/status.md), [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0027](../plan/adr-0027-summary.md)
