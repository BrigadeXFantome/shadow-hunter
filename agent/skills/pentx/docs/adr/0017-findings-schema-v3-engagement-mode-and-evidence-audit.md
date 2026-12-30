# ADR-0017 — Findings schema v3, engagement mode propagation, and evidence audit journal

- **Status:** Accepted
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Amends:** ADR-0016 (replaces only the schema-v2 and optional-engagement-mode constraints; write verification, redaction, and idempotent PoC refresh remain in force)

## Context and problem statement

Findings and audio evidence artifacts carried integrity metadata but no
authoritative engagement mode. The same finding could therefore be merged
across `client`, `lab`, and `ctf` contexts without a detectable conflict, and
new records could not state the authorization context that produced them.
Legacy archives must remain readable without inventing a mode, while new
writes need a strict, self-describing contract and a fail-closed response to
future schema versions.

Evidence creation, refresh, and pruning also lacked a dedicated append-only
lifecycle journal. `mission/retention.jsonl` records retention and pruning
operations, but it does not form a complete chain for evidence writes and
refreshes and is intentionally separated from finding content. A tampered or
partially written audit trail must block mutations instead of silently
accepting an unverifiable history.

## Decision drivers

- Preserve legacy finding and evidence artifacts without silent migration or
  false mode attribution.
- Make engagement context explicit and conflict detection deterministic.
- Fail closed on unsupported schemas, invalid modes, and broken audit chains.
- Keep evidence artifacts content-addressed and free of chain/compaction
  fields or raw secrets.
- Keep the evidence audit journal separate from finding data and from the
  retention ledger, while providing tamper-evident append and verification.
- Provide direct compliance tests and documentation-drift assertions.

## Considered options

1. **Add an optional `engagement_mode` to schema v2 without a version bump.**
   Pros: minimal change. Cons: old and new records remain indistinguishable,
   absent mode cannot be interpreted safely, and conflicting contexts merge
   without a contract.
2. **Require v3 everywhere and migrate all archives in place.** Pros: one
   format. Cons: rewrites history, cannot recover unknown modes, and breaks
   read-only legacy stores.
3. **Introduce schema v3 with strict new-write rules, explicit legacy
   compatibility, conflict rejection, and a dedicated hash-chained evidence
   audit journal.** Pros: explicit provenance, deterministic merge behavior,
   no invented modes or silent rewrites, and independently verifiable
   lifecycle history. Cons: two compatibility paths and an additional locked
   append-only file to maintain and test.

## Decision outcome

Choose option 3. `findings_schema.py` defines `SCHEMA_VERSION = 3`,
`LEGACY_SCHEMA_VERSION = 2`, `SUPPORTED_SCHEMA_VERSIONS = (1, 2, 3)`, and
`ENGAGEMENT_MODES = ("client", "lab", "ctf")`.

Binding rules:

- New finding writes with a mode MUST use `schema_version: 3` and MUST carry
  one of `client`, `lab`, or `ctf` on both the finding and any evidence
  artifact. Inputs are trimmed and lowercased; invalid values raise
  `EngagementModeError`.
- A schema v3 finding or artifact missing `engagement_mode` is invalid. A
  conflict between the finding mode, artifact mode, explicit argument, or
  runtime context MUST raise `EngagementModeError`; it MUST NOT be resolved
  by silently choosing one value.
- Schema v1 and v2 findings and artifacts remain readable. Legacy v2 records
  without a mode remain valid and may remain `Confirmed`; migration MUST NOT
  invent or backfill `engagement_mode`. An explicit mode supplied on a new
  write or merge promotes the result to v3 and propagates the mode to the
  artifact.
- Schema versions greater than 3 MUST fail closed with a schema-version error
  in validation, migration, artifact checks, merging, and store loading;
  booleans, non-integers, and values below 1 are also rejected.
- `merge_findings()` MUST propagate a single agreed mode, reject distinct
  modes with `engagement_mode conflict`, preserve the strongest
  status/severity signal, and keep legacy v2 output when neither side has a
  mode. Store directory merges MUST apply the same rules without rewriting
  source files.
- `run_context.py`, `action_executor.py`, `technique_actions.py`, and
  `phase_exploit.py` propagate a validated context mode into findings and
  generated artifacts; invalid context metadata is rejected at the context
  boundary and never silently becomes a valid mode.
- Evidence artifacts MUST NOT contain chain or compaction fields:
  `previous_digest`, `previous_sha256`, `previous_hash`, `chain`,
  `chain_truncated`, `chain_hash`, `chain_index`, and `pruned_count`.
- `pentx_common.FindingsStore` writes evidence lifecycle events to
  `evidence_audit.jsonl` using `audit_journal.py`:
  `audit_journal.SCHEMA_VERSION = 1`,
  `AUDIT_FILENAME = "evidence_audit.jsonl"`, and
  `GENESIS_HASH = "0" * 64` (records carry `schema_version = 1`). Each
  canonical JSONL record contains
  `schema_version`, `seq`, `event_type`, `timestamp`, `artifact_id`,
  `artifact_hash`, `artifact_sha256`, `engagement_mode`, `result`, `details`,
  `prev_hash`, and `hash`.
- The journal MUST be append-only and hash-chained, locked for concurrent
  writes, written with private permissions, and durably flushed before a
  mutation is reported successful. Verification MUST reject tampering,
  deletion, reordering, truncation, gaps, malformed records, and invalid
  hashes; store writes and pruning MUST abort when verification fails.
- Journal events for store and prune operations are `artifact_stored`,
  `artifact_refreshed`, `artifact_prune_intent`, `artifact_pruned`,
  `proposal_prune_intent`, and `proposal_pruned`. Audit records MUST NOT
  contain raw or secret detail fields, including `raw_output`,
  `artifact_content`, `content`, `payload`, `poc`, `poc_request`,
  `poc_response`, `request`, `response`, `headers`, `cookies`, `token`,
  `password`, `secret`, `stdout`, and `stderr`. Detail depth, item count,
  string length, event names, and SHA-256 fields are bounded and validated.
- Read-only operations (`verify_evidence_audit()`, `verify_audit_chain()`,
  inventory, and store initialization) MUST NOT create `evidence_audit.jsonl`
  or `retention.jsonl`. Retention and prune intent/result records still go to
  `mission/retention.jsonl` under ADR-0015; the evidence journal is an
  additional, scoped lifecycle ledger and does not replace or rewrite it.

## Consequences

### Positive

- Findings and evidence carry explicit engagement provenance, and conflicting
  modes cannot be merged or silently normalized.
- Legacy v1/v2 stores remain usable and read-only verification stays
  side-effect free.
- Evidence lifecycle operations are independently tamper-evident and
  secret-free, and audit integrity failures block destructive mutations.

### Negative

- New writes carry schema-v3 branching logic and two compatibility paths.
- Every evidence write/refresh/prune performs locked, hashed, fsynced journal
  appends, increasing I/O and implementation surface.
- Callers must supply or propagate engagement mode deliberately; omitting it
  keeps legacy behavior rather than guessing a context.

### Risks

- **Mode contamination across engagements.** Detected by explicit conflict
  rejection and by mode propagation tests across schema, store, merge, and
  executor paths; mitigation is fail-closed rejection with no implicit
  overwrite.
- **Silent legacy breakage.** Detected by legacy v2 and v1 migration tests;
  mitigation is preserving v2 without a mode and rejecting only invalid v3 or
  future schemas.
- **Audit trail tampering or leakage.** Detected by chain verification and
  forbidden-field tests; mitigation is private locked appends, canonical
  hashing, redaction constraints, and abort-before-mutation behavior.

## Security and operational impact

- **Threat model:** evidence metadata and lifecycle history are integrity-
  sensitive local state; an attacker with filesystem write access cannot
  alter, reorder, truncate, or delete journal records without verification
  failing, and cannot use mode conflicts to merge findings across engagement
  contexts.
- **Fail-closed behavior:** invalid modes, missing v3 modes, unsupported
  versions, and corrupt audit chains raise typed errors before evidence
  mutation or pruning. A failed audit append prevents the related write or
  deletion.
- **Operator-visible changes:** new stores record `schema_version: 3` and the
  engagement mode when supplied; existing v2 files remain valid and unchanged
  until explicitly rewritten. `evidence_audit.jsonl` appears at the store root
  only after a mutating evidence operation.
- **Migration and rollback:** no bulk migration is required or permitted.
  Reverting the code leaves legacy-compatible v2 data readable; v3 data is
  intentionally rejected by older code and must not be down-converted silently.

## Compliance tests

- `test_findings_schema.py`: v3 requires a mode on findings and artifacts,
  legacy v2 without mode stays valid and `Confirmed`, future versions fail
  closed, migration rejects missing/conflicting modes, merge rejects mode
  conflicts, and artifact chain fields are forbidden.
- `test_engagement_mode_propagation.py`: normalization, no invented modes,
  context-to-finding/artifact propagation, priority/conflict handling,
  immutability of inputs, store and directory merge behavior, and executor /
  technique / recapture propagation.
- `test_common_store.py`: new writes use v3 and mode, legacy v2 additions stay
  v2 and `Confirmed`, future archives fail closed, and dedup/merge preserve
  strongest signals.
- `test_audit_journal.py`: canonical hashing, aliasing, chain verification
  against tamper/delete/reorder/truncate, private permissions, concurrent
  queued appends, secret/raw-field rejection, read-only operations not
  creating journals, metadata-only events, corruption blocking writes/prune,
  prune intent/result records, and failed append preventing deletion.
- `test_docs_consistency.py`: schema v3, legacy compatibility, mode, journal
  filename/version/genesis constants, and ADR/index/summary documentation
  claims remain synchronized with runtime constants.

## Links

- Related ADRs: [ADR-0010](0010-evidence-integrity-and-reporting.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0016](0016-evidence-artifact-write-integrity-and-poc-refresh.md)
- Design: [data model](../design/data-model.md),
  [reporting](../design/reporting.md),
  [interfaces](../design/interfaces.md),
  [architecture](../design/architecture.md)
- Code: `scripts/lib/findings_schema.py`, `scripts/lib/audit_journal.py`,
  `scripts/lib/evidence_audit.py`, `scripts/lib/pentx_common.py`,
  `scripts/lib/run_context.py`, `scripts/lib/action_executor.py`,
  `scripts/lib/technique_actions.py`, `scripts/lib/phase_exploit.py`
- Tests: `scripts/tests/test_findings_schema.py`,
  `scripts/tests/test_engagement_mode_propagation.py`,
  `scripts/tests/test_audit_journal.py`,
  `scripts/tests/test_common_store.py`,
  `scripts/tests/test_docs_consistency.py`
- French summary: [Résumé ADR-0017](../plan/adr-0017-summary.md)
