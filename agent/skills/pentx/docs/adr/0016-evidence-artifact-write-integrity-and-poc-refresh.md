# ADR-0016 — Evidence artifact write verification and idempotent PoC refresh

- **Status:** Accepted
- **Date:** 2026-12-29
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none
- **Amends:** ADR-0010, ADR-0015 (closes evidence write and refresh gaps without changing their retention or reporting decisions)

## Context and problem statement

The packaging contracts review identified three fail-open or unstable behaviors
in the evidence path:

1. `FindingsStore._store_artifact()` trusted a caller-declared
   `artifact_sha256`, `sha256`, or `hash` and persisted the raw bytes without
   checking that the declaration matched the content digest. A finding could
   therefore reference bytes whose metadata claimed a different hash.
2. `FindingsStore.set_poc()` always replaced the artifact and regenerated
   `timestamp`/`captured_at`, even when the stored content and metadata were
   identical. Repeated verification produced needless evidence churn and made
   replay non-idempotent. Raw PoC strings may also differ beyond the default
   truncation limit while producing the same stored content, so equality must
   be based on the stored artifact digest, not only on raw input strings.
3. `make_evidence_artifact()` redacted raw output, command, and target, but its
   `redaction.patterns` metadata only reported patterns found in raw output.
   The reported redaction provenance was therefore incomplete.

The fix MUST preserve legacy artifact compatibility, the finding schema version
(`SCHEMA_VERSION = 2`), the public `Confirmed` → `Suspected` downgrade contract,
and the existing retention/compaction policy in ADR-0015.

## Decision drivers

- Never store bytes under a declared hash that does not match those bytes.
- Fail closed on invalid evidence without silently repairing or confirming it.
- Make unchanged PoC refreshes idempotent and timestamp changes content-driven.
- Report complete, deterministic redaction provenance while preserving strict
  unverified-redaction semantics.
- Preserve legacy artifacts, schema v2, and existing operator workflows.
- Keep the behavior directly testable without network or external tools.

## Considered options

1. **Trust declared hashes and overwrite metadata on refresh.** Minimal change,
   but permits metadata/content substitution and non-idempotent replay. Rejected.
2. **Silently recompute and replace mismatched hashes during storage.** Avoids
   write failures, but hides integrity errors and turns a corrupt declaration
   into an apparently valid artifact. Rejected.
3. **Validate every declared hash before writing, reject mismatches in the
   storage primitive, and preserve the downgrade path at ingestion.** Chosen.
   The write primitive fails closed, while `FindingsStore.add()` keeps its
   established contract of downgrading invalid `Confirmed` findings to
   `Suspected` without persisting raw output or repairing the declaration.
4. **Keep regenerating timestamps on every `set_poc()` call.** Simple, but
   breaks idempotence and obscures whether evidence actually changed. Rejected.
5. **Compare stored digest and normalized metadata before refreshing.**
   Chosen. Identical content preserves timestamps and avoids writes; changed
   content refreshes UTC timestamps; metadata-only changes preserve them.

## Decision outcome

Evidence artifact storage MUST verify declared hashes against the bytes being
persisted, and PoC refresh MUST be idempotent for unchanged evidence.

### Artifact write verification

- Before creating the evidence directory or writing a file,
  `FindingsStore._store_artifact()` MUST recompute SHA-256 over the bytes from
  `raw_output` and compare it with every present, non-empty declared hash among
  `artifact_sha256`, `sha256`, and `hash`.
- Declared hashes MUST be normalized (accepting the `sha256:` prefix and
  hexadecimal case) and MUST match the recomputed digest. A malformed value or
  mismatch MUST raise `EvidenceArtifactError` before any directory, file, or
  finding mutation.
- After a successful verification and atomic write, the stored artifact MUST
  omit `raw_output`, set `artifact_sha256` to `sha256:<digest>`, set `sha256`
  to `<digest>`, and set `artifact_path` to `evidence/<digest>.txt`. Legacy
  artifacts that only declared `hash` remain readable and are validated through
  the same normalized digest rules.
- The public ingestion path (`FindingsStore.add()` / preparation) MUST preserve
  its fail-closed downgrade semantics: an artifact whose hash diverges or whose
  file is missing/tampered MUST NOT yield `Confirmed`; the finding becomes
  `Suspected` (`status_reason = artifact_invalid`), raw output is stripped, and
  no evidence file is written. Invalid declarations MUST NOT be silently
  repaired.
- Missing, corrupt, or mismatched artifact files continue to invalidate
  confirmation on validation and reload.

### Idempotent PoC refresh

- `set_poc()` MUST validate the existing artifact and compare the digest of the
  actual stored artifact content with the digest of the refreshed canonical
  artifact content (after default truncation at `DEFAULT_ARTIFACT_MAX_CHARS =
  8192` and redaction). Metadata comparison MUST ignore derived/hash fields,
  artifact paths, raw payload fields, and timestamp fields.
- When the stored content, non-derived metadata, and existing artifact are
  valid and identical, `set_poc()` MUST preserve the existing artifact and its
  `timestamp`/`captured_at`, MUST NOT rewrite the evidence file, and MUST NOT
  persist the finding when no field changed.
- When content is identical but metadata differs, `set_poc()` MUST preserve
  existing timestamp fields (including their absence) and update only the
  canonical metadata/artifact.
- When content differs, `set_poc()` MUST generate one current UTC timestamp and
  assign it to both `timestamp` and `captured_at`, removing stale alternate
  timestamp keys before persisting the new content-addressed artifact. Existing
  evidence files are immutable and are not deleted by this refresh.
- A candidate that fails artifact validation MUST downgrade the finding to
  `Suspected` with `status_reason = artifact_invalid`; it MUST NOT be promoted.
  An invalid or missing existing artifact MUST NOT be treated as identical.
- PoC refresh MUST NOT add hash-chaining fields (`previous_digest`,
  `previous_sha256`, `chain`, `chain_truncated`, `pruned_count`) and MUST NOT
  introduce retention/compaction schema changes, bump `SCHEMA_VERSION`, or
  require `engagement_mode` in artifacts.

### Redaction metadata and fail-closed semantics

- `make_evidence_artifact()` MUST apply the centralized redaction pass to raw
  output, `command` (a string or each element of a list/tuple), and `target`
  before hashing and persistence. `redaction.patterns` MUST be the sorted unique
  union of all applied patterns across those fields, including configured extra
  patterns. `redaction.applied = true` records that this redaction pass ran.
- Existing `redaction.applied = false` markers on findings MUST be preserved;
  code MUST NOT coerce `false` to `true`. Reports and exports MUST continue to
  fail closed (`ReportRedactionError`) when redaction is not verified.
- Evidence validation continues to reject artifacts whose redaction is not
  verified.

## Consequences

### Positive

- Evidence bytes and declared hashes cannot diverge through normal storage.
- Corrupt declarations are detectable and fail closed instead of being masked.
- Unchanged PoC refreshes no longer rewrite evidence or timestamps; replay is
  deterministic.
- Redaction metadata accurately lists every pattern applied across raw output,
  command, and target.
- Legacy artifacts and existing public downgrade behavior remain compatible.

### Negative

- Direct `_store_artifact()` callers must supply a correct declared hash or omit
  it; divergent declarations now raise `EvidenceArtifactError`.
- `set_poc()` performs digest and metadata comparison before deciding whether to
  write, adding a small amount of local work.
- Metadata-only updates and real content changes still rewrite the artifact
  record (and content changes rewrite the content-addressed file).

### Risks

- **Legacy declared-hash aliases differ in format.** Mitigation: validate every
  present alias through one normalizer and canonicalize all output aliases.
- **Stale timestamps survive a real content change.** Mitigation: refresh both
  `timestamp` and `captured_at` from one UTC clock read when content differs.
- **Incomplete redaction provenance.** Mitigation: union and sort applied
  patterns across raw output, command, and target, including extra patterns.
- **Downgrade semantics accidentally replaced by exceptions.** Mitigation:
  preserve and test `FindingsStore.add()` downgrade behavior alongside strict
  `_store_artifact()` rejection.

## Security and operational impact

- Threat model impact: an attacker or buggy caller can no longer persist
  arbitrary bytes under a mismatched declared checksum through the storage
  primitive. Corrupt findings remain `Suspected` and cannot be reported as
  `Confirmed`.
- Failure mode and fail-closed behavior: hash mismatch/malformed declaration
  aborts direct storage before mutation; invalid or tampered artifacts downgrade
  confirmation; unverified redaction remains fail-closed in reports.
- Operator-visible changes: unchanged PoC refreshes keep their original
  timestamps and do not touch the evidence file; real content changes receive a
  new UTC timestamp and content-addressed artifact. Existing evidence files are
  preserved.
- Migration and rollback: no schema migration is required. Existing schema v2
  findings and legacy hash aliases remain readable. Reverting removes the new
  verification and idempotence behavior without altering stored content.

## Compliance tests

- `scripts/tests/test_evidence_integrity.py`:
  - canonicalizes valid declared hashes (including legacy `hash`) into
    `artifact_sha256`/`sha256` and verifies stored bytes;
  - rejects divergent/malformed declared hashes before writing any evidence
    file;
  - preserves public `Confirmed` → `Suspected` downgrade without repair or raw
    persistence;
  - records the sorted unique pattern union across raw output, command, and
    target;
  - migration preserves `redaction.applied = false`.
- `scripts/tests/test_lot0_contracts.py`:
  - unchanged `set_poc()` content/metadata preserves artifact, timestamps, and
    avoids `_save()`;
  - changed content refreshes coherent UTC `timestamp`/`captured_at` and adds
    no chaining/truncation fields;
  - `redaction.applied = false` is preserved and secrets are not persisted.
- Existing suites `test_findings_schema.py`, `test_common_store.py`,
  `test_report_gen.py`, and `test_docs_consistency.py` remain green, including
  the `SCHEMA_VERSION = 2` assertion.

## Links

- [ADR-0010](0010-evidence-integrity-and-reporting.md)
- [ADR-0015](0015-storage-retention-compaction-and-config.md)
- [French summary](../plan/adr-0016-summary.md)
- [Data model](../design/data-model.md)
- Code: [`pentx_common.py`](../../scripts/lib/pentx_common.py),
  [`findings_schema.py`](../../scripts/lib/findings_schema.py),
  [`report_gen.py`](../../scripts/lib/report_gen.py)
- Tests: [`test_evidence_integrity.py`](../../scripts/tests/test_evidence_integrity.py),
  [`test_lot0_contracts.py`](../../scripts/tests/test_lot0_contracts.py)
