# Runbook — recovery

## Principles

- Never edit a WAL/ledger to hide corruption.
- Recovery is explicit and audited.
- If integrity cannot be proven, run read-only/simulation.

## Symptoms

- `Integrity-Error` on mission start.
- Replay hash mismatch.
- Snapshot checksum mismatch.
- Approval ledger chain broken.
- Mission state references a missing action/evidence.

## Triage

1. Stop the mission; prevent new actions.
2. Copy the session directory to a safe location.
3. Identify the first invalid entry:
   - action journal: `mission/actions.jsonl`;
   - approval ledger: `mission/approvals.jsonl`;
   - graph events: `graph-events.jsonl`;
   - snapshot: SQLite.
4. Record the failing line/hash and the expected `prev_hash`.
5. Determine whether the tail is truncated (incomplete last line) or the middle
   is corrupt.

## Tail truncation

- If only the last record is incomplete, the documented policy may ignore it on
  replay.
- Do not truncate middle entries.
- Record the ignored tail in the recovery log.

## Middle corruption

- Fail closed. Do not continue the mission.
- Restore from the last valid snapshot and replay only verified events.
- If no valid snapshot exists, the mission is read-only; preserve evidence and
  notify the operator.
- Open an incident issue with hashes and timestamps.

## Approval ledger

- A broken chain invalidates approvals.
- Do not recreate approvals automatically.
- Issue new approvals under a valid mandate after recovery.
- The active ledger format is `schema_version: 2`. A v1 ledger
  (`schema_version: 1`, `record_hash`, `requested_at`, `max_uses`, `use_count`)
  is rejected with an integrity error and must never be edited or read as v2.
- Explicit migration is offline and preserves a backup by default:

  ```python
  from lib.approvals import migrate_v1_to_v2

  migrate_v1_to_v2("mission/approvals.jsonl")
  ```

  Migration first verifies the complete v1 hash-chain, converts every event to
  canonical v2 fields and hashes, validates the migrated chain, writes
  atomically with `0600`, and keeps `approvals.jsonl.v1.bak` for in-place runs.
  Use a distinct `target_path` to migrate a copy, or `backup=False` only for an
  explicit in-place migration without a backup. Corrupt v1 chains, mixed
  versions, and unknown schema versions fail closed without modifying files.
- After migration, verify the chain and keep the backup read-only for audit; do
  not resume until the operator validates the recovered approvals.

## Storage retention configuration and audit

- D2b-1 (PR #70, review) implements runtime `StorageRetentionConfig` resolution
  and the hash-chained `mission/retention.jsonl` ledger. D2b-2 will add the
  `pentx storage status|compact|prune` CLI; until it ships, no `pentx storage`
  command is available.
- `pentx storage status` (D2b-2) will be read-only and must show every active
  threshold and policy flag with its source (`default`, `config`, `env`, or
  `cli`). An invalid configuration already fails closed at runtime with a typed
  error; fix the offending layer or unset it. Do not add fallback defaults or
  edit retention logic to bypass validation.
- Thresholds come only from `StorageRetentionConfig` defaults or explicit
  operator overrides (ADR-0015). Defaults are 8 MiB / 4 archives for ops logs,
  64 MiB for graph compaction (or explicit), and no automatic purge for audit
  chains, graph archives, or evidence.
- Retention mutations (D2b-1 migration/compaction; D2b-2 rotation/prune) are
  recorded in the hash-chained `mission/retention.jsonl`. Never delete or edit
  that ledger to hide a failure. If the audit ledger cannot be written,
  compaction, migration, and future rotation/prune must not proceed.

## Operational log rotation (D2b-2, not yet available)

- Once D2b-2 is delivered, inspect `mission/trace.jsonl`,
  `output/gate-audit.jsonl`, their sealed archives, and
  `mission/retention.jsonl` entries together. Readers must aggregate retained
  archives and the active segment in order.
- If rotation or archive checksums mismatch, stop mutation and preserve all
  segments. Do not split a JSONL record or remove an archive outside the
  configured ops cap.
- Automatic archive removal will apply only to ops logs under
  `ops_log_keep_archives`; it never applies to audit chains, graph archives, or
  evidence. D2b-1 does not rotate ops logs.

## Graph snapshot

- Validate checksum, `snapshot_schema_version`, `graph_version`, and
  `last_event_hash`/checkpoint anchor.
- A v1 snapshot is read without auto-migration. Migrate explicitly offline with
  `migrate_snapshot_v1_to_v2`; verify the v1 source, keep
  `graph-snapshot.sqlite3.v1.bak`, and never continue if migration validation
  fails.
- A corrupt or invalid snapshot falls back to full replay only when event
  integrity can be proven from retained segments; otherwise fail closed and
  preserve the graph/read-only export. No planning on unproven state.
- For compaction incidents, verify snapshot, sealed archive segments, and
  checkpoints together. Compaction never deletes archives; missing retained
  archives or checkpoint mismatches fail closed. Do not synthesize a missing
  segment or rewrite the active tail by hand.

## Evidence

- Verify content hashes.
- A missing/tampered artifact invalidates the associated finding; downgrade to
  `Suspected` or remove the confirmation.
- Keep raw artifacts restricted. Default retention is keep all; D2b-2 plans
  explicit `pentx storage prune --confirm` (not yet available) with SHA-256
  verification, referenced-finding downgrade, and retention audit
  intent/result. Never manually delete evidence or rewrite finding references
  to hide a proof loss.

## After recovery

1. Run the full test suite.
2. Re-verify mandate, scope, policy, and epoch.
3. Resume in Co-Pilot, not Auto-Pilot.
4. Document the incident and the root cause.
