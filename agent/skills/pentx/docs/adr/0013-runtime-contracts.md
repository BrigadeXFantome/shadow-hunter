# ADR-0013 — Shared runtime contracts for commands and observation

- **Status:** Accepted
- **Date:** 2026-12-24
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Command, observation, and future agent/module code currently exchange loose
dictionaries and separate actor, mission, and branch strings. The observation
service accepts actor and agent metadata, while command paths are being
introduced for the C1 runtime. Without a shared vocabulary:

- identity and operator status can be inferred implicitly or lost between
  layers;
- two writers can believe they own the same branch, or a stale writer can act
  with an old epoch;
- an observation or command can reference knowledge from another mission;
- secrets or executable paths can enter declarative metadata;
- equivalent inputs produce different canonical JSON and digests.

The failure mode is not a missing feature: it is authority, ownership, or data
being accepted implicitly and crossing a trust boundary.

## Decision drivers

- Fail closed on malformed, incomplete, unknown, or secret-bearing values.
- Make operator authority and single-writer branch ownership explicit.
- Keep knowledge references content-addressed and mission-bound.
- Use deterministic serialization and digests for audit and event payloads.
- Stay local, standard-library-only, and compatible with Python 3.11/Termux.
- Provide a stable boundary before `CommandService` and module loading exist.

## Considered options

1. **Keep ad hoc dictionaries and actor strings.** Minimal work, but preserves
   implicit identity, inconsistent validation, and ambiguous leasing.
2. **Give each service its own private models.** Better locally, but the same
   concept drifts between observation, commands, journals, and modules.
3. **One shared immutable contract module with strict envelopes.** Chosen.
4. **Adopt an external schema or validation library.** Adds a dependency,
   package supply-chain surface, and runtime weight for a small vocabulary.

## Decision outcome

Create `agent/skills/pentx/scripts/lib/runtime_contracts.py` as the single
standard-library vocabulary for runtime identity, execution context, branch
leases, agent/module declarations, and knowledge references.

### Common rules

- Every contract is a frozen dataclass serialized with exactly
  `contract` (`<ClassName>`) and `schema_version` (`"1.0"`), plus its declared
  fields. Missing, unknown, mistyped, or non-string-keyed fields MUST be
  rejected.
- Lists of identifiers MUST be sequences of canonical identifiers; duplicates
  MUST be rejected and accepted entries are normalized in sorted tuple order.
  Scalar identifiers MUST be non-empty, ASCII canonical tokens and MUST NOT
  contain path traversal or whitespace.
- Optional text fields are explicit empty strings in canonical form; `null` is
  not a valid substitute. Optional timestamp `released_at` is an empty string
  until release.
- Timestamps MUST be ISO-8601 with a timezone and are normalized to UTC `Z`
  form. Naive timestamps and windows where `expires_at <= acquired_at` MUST be
  rejected.
- Secret-like text and sensitive values MUST be rejected using the existing
  `graph_events.ensure_no_secrets` rules. Validation errors MUST NOT echo the
  rejected secret.
- Canonical JSON MUST be UTF-8, key-sorted, compact, and derived from validated
  JSON values through `graph_events` helpers. Digests are `sha256:<hex>` over
  that canonical JSON.
- Invalid input raises `RuntimeContractError` (`runtime_contract_invalid`).
  The module itself MUST NOT perform filesystem, network, subprocess, or code
  loading operations; secret scanning is delegated to the existing
  `graph_events`/`findings_schema` rules.

### Contracts

- **`ActorRef`** — `actor_id` and `kind`, where `kind` is one of `operator`,
  `agent`, `service`, or `system`. Operator authority exists only when `kind`
  is explicitly `operator`; `require_operator()` MUST reject every other kind.
  An `actor_id` that looks like an operator MUST NOT grant authority.
- **`ExecutionContext`** — `request_id`, `mission_id`, `branch_id`, `actor`,
  optional `session_ref`, and optional `mandate_id`. Every command carries this
  context explicitly; no mission, branch, or actor is inherited from process
  globals or environment. The optional correlation handle is named
  `session_ref`, not `session_id`, because the event secret scanner reserves
  `session_id` as a sensitive key and contracts must be safe to embed in graph
  and journal event payloads.
- **`BranchLease`** — `lease_id`, `mission_id`, `branch_id`, `holder`,
  positive integer fencing `epoch`, `acquired_at`, `expires_at`, and optional
  `released_at`. A lease is active only when unreleased and
  `acquired_at <= now < expires_at`. `assert_active(now, actor=..., mission_id=...,
  branch_id=..., epoch=...)` MUST reject released, not-yet-active, expired, or
  mismatched writer/mission/branch/epoch values. The fencing token is
  `mission_id:branch_id:epoch`. At most one active writer lease may exist per
  mission branch; read-only observation MUST NOT acquire a writer lease.
  Durable lease acquisition, release, and epoch increment belong to the later
  command/state service and MUST follow ADR-0011 atomic persistence rules.
- **`AgentSpec`** — declarative `agent_id`, `name`, `version`, capabilities,
  module IDs, and description. It MUST NOT grant scope, mandate, approval,
  capability execution, or destructive authority.
- **`ModuleManifest`** — declarative `module_id`, `version`, commands,
  capabilities, dependencies, and description. It MUST NOT contain
  entrypoints, filesystem paths, or executable code, and MUST reject
  self-dependencies. Capabilities remain declarations to be checked by the
  module registry and the normal gate/risk path.
- **`KnowledgeRef`** — `ref_id`, closed `kind` (`evidence`, `finding`,
  `knowledge`, `graph_node`, `graph_edge`), lowercase 64-hex content `sha256`,
  `mission_id`, optional canonical `source`, and optional safe `label`.
  It is a content-addressed pointer only: it MUST NOT carry raw content,
  filesystem paths, or secrets. `assert_for_mission(mission_id)` MUST reject a
  cross-mission reference.

These contracts are a vocabulary and validation boundary only. They MUST NOT
replace mandate verification, scope resolution, risk budget, approvals, gate
decisions, journal integrity, or evidence redaction. Callers remain responsible
for those controls and for verifying `KnowledgeRef` content hashes when
loading referenced artifacts.

### Implementation status (2026-12-25)

C1 (`206ee69`, PR #59), C2 (`ca83cc1`, PR #60), and C3 (`63fd5af`, PR #61) were
merged into `feat/s5-business-ux` and included in S5, promoted to `main` via PR
#62 (`66a2416`, tag `pentx-autonomy-s5`): `runtime_contracts.py`,
`command_service.py`, the `branch.resume` pilot, `module_registry.py` with the
strict `config/modules.json` catalog, and `module_bindings.py` with the default
`mission-core` → `branch.resume` binding. Observation projections (`1.1`–`1.3`)
remain read-only and grant no authority. C4 (`pentx command`) is implemented on
`feat/c4-command-cli`, rebased on `main` and pending review/merge, on top of
the C1–C3 contracts. No dynamic loading, plugin execution, or new authority is
added by C1–C4.

### Compatibility and migration

- Version `1.0` is fail-closed: unknown schema versions are rejected. Additive
  or semantic changes require a schema version change and an ADR update or
  superseding ADR.
- Observation snapshot schema and existing CLI output are unchanged in this
  increment. `ObservationService` and the future `CommandService` should adopt
  these contracts through explicit adapters so existing payload keys remain
  compatible during migration.
- Unknown contract names or classes MUST fail closed; there is no permissive
  fallback parser.

### Deferred proposals (not part of this ADR)

The following proposals are recorded for D5/E1–E4 and are not accepted
contracts, not implemented in S5, and not authorized by this ADR. They are
inspired by concepts reviewed in `artex-phantom`, without importing AGPL code.
Adopting any of them requires a new or updated ADR, explicit validation, and
fail-closed tests:

- **Versioned scope (`scope.propose`)**: agent-submitted proposals with evidence
  and justification; auto-inclusion only when already covered by the initial
  signed mandate; asynchronous operator approval for any expansion; fail-closed
  rejection of denylists and forbidden zones. The agent never freely mutates
  scope.
- **Mandatory traffic proxy**: central network checkpoint for active-scope
  filtering and rate limiting, producing replayable evidence for
  `ObservationService`; bypass fails closed.
- **Sandboxed shell / Kali execution contract**: isolated ephemeral container
  execution correlated with `BranchLease`, `ActorRef`, and `request_id`.
- **Two-stage dynamic tools/skills/MCP (`tool.propose`)**: sandbox prototyping
  first, then static analysis/validation and operator approval before promotion
  into `ModuleRegistry`; no direct dynamic loading.
- **Persistent event-driven planner and bounded hierarchical orchestration**:
  durable planning state/events and bounded planner/worker hierarchy, to be
  studied only after D1 (process isolation/compensation) and D2 (retention and
  SQLite compaction).

## Consequences

### Positive

- Identity, operator authority, and branch ownership have one tested meaning.
- Stale writers and cross-mission knowledge references fail before side effects.
- Metadata cannot smuggle secrets, paths, or executable entrypoints.
- Canonical serialization and digests are deterministic across services.
- No new dependency or platform requirement.

### Negative

- More explicit fields at call sites and adapters.
- Every declarative field name is closed; adding metadata later requires a
  schema update.
- Strict timestamp and identifier normalization rejects otherwise convenient
  free-form strings.

### Risks

- **Over-trusting declarations.** An `AgentSpec` or `ModuleManifest` could be
  mistaken for authorization. Mitigation: normative non-authority rule,
  mandatory gate/registry checks, and review of callers.
- **Lease enforcement only in value objects.** A caller could skip
  `assert_active`. Mitigation: the subsequent command service MUST make lease
  checks mandatory before persistence or execution; tests cover every rejection
  branch here.
- **False-positive secret rejection.** Conservative scanning may reject
  unusual labels. Mitigation: keep labels short and non-sensitive; never weaken
  the scanner for persisted data.
- **Schema churn.** Tight closed envelopes require coordinated updates.
  Mitigation: versioned schema and explicit adapters rather than ad hoc fields.

## Security and operational impact

- Threat model impact: closes implicit operator identity, stale-writer
  mutation, cross-mission knowledge reuse, path/entrypoint injection into
  declarations, and secret leakage into metadata.
- Failure mode and fail-closed behavior: any malformed, unknown, expired,
  released, mismatched, or secret-bearing value raises `RuntimeContractError`
  and MUST NOT be persisted, logged with sensitive content, or executed.
- Operator-visible changes: none in this increment; no existing CLI or
  observation output changes.
- Migration and rollback: additive module and documentation only. Existing
  runtime paths are unchanged until later services opt in; rollback is removal
  of the module and its docs before adoption.

## Compliance tests

Implementation tests live in
`agent/skills/pentx/scripts/tests/test_runtime_contracts.py` and MUST cover:

- All six contracts are immutable, roundtrip through `to_dict`/`from_dict` and
  `contract_from_dict`, and produce deterministic canonical JSON and SHA-256
  digests.
- Missing, unknown, mistyped, non-object, wrong-contract, and wrong-schema
  envelopes fail closed.
- `ActorRef` accepts only the four kinds; non-operator kinds cannot pass
  `require_operator()`, even with an operator-looking identifier.
- `ExecutionContext` requires explicit identifiers and actor; `session_ref`
  serialization is accepted by the event secret scanner.
- `BranchLease` active boundaries are half-open; released, not-yet-active,
  expired, wrong-holder, wrong-mission, wrong-branch, and stale-epoch writes are
  rejected; invalid epochs, timezones, and windows are rejected.
- `AgentSpec` and `ModuleManifest` normalize unique sorted lists, reject
  duplicates/self-dependency, and reject unknown `entrypoint`/`path` fields.
- `KnowledgeRef` requires valid kind and lowercase SHA-256, rejects paths and
  secrets, and rejects cross-mission checks.
- Secret-like values are rejected without being echoed in the error.
- The module imports no third-party packages and performs no direct I/O.

## Links

- [`../design/interfaces.md`](../design/interfaces.md)
- [`../design/architecture.md`](../design/architecture.md)
- [`../plan/adr-0013-summary.md`](../plan/adr-0013-summary.md)
- [`../plan/implementation-plan.md`](../plan/implementation-plan.md)
- [`../plan/backlog.md`](../plan/backlog.md)
- ADR-0001, ADR-0005, ADR-0009, ADR-0010, ADR-0011
- Code: `scripts/lib/runtime_contracts.py`,
  `scripts/lib/graph_events.py`
- Tests: `scripts/tests/test_runtime_contracts.py`
