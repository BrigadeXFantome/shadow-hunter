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

- D2b-1 is merged into `main` via PR #70 (`3e5eba3`): runtime
  `StorageRetentionConfig` resolution and the hash-chained
  `mission/retention.jsonl` ledger. D2b-2 is merged into `main` via PR #71
  (`4136d0a`) and adds the `pentx storage status|compact|prune` CLI and ops
  rotation/evidence prune; D2 is complete (D2c deferred).
- `pentx storage status` is read-only and shows every active threshold and
  policy flag with its source (`default`, `config`, `env`, or `cli`); use
  `--json` for machine-readable output. An invalid configuration fails closed
  with a typed error and non-zero exit; fix the offending layer or unset it. Do
  not add fallback defaults or edit retention logic to bypass validation.
- `pentx storage compact --mission-dir PATH --confirm` compacts the graph tail
  explicitly; `pentx storage prune --mission-dir PATH --confirm` deletes only
  verified orphan evidence and expired unconsumed proposals. Both audit in
  `mission/retention.jsonl` and never proceed on failed audit or verification.
  `--include-referenced` is required to delete referenced evidence and downgrades
  affected `Confirmed` findings to `Suspected` before deletion.
- Thresholds come only from `StorageRetentionConfig` defaults or explicit
  operator overrides (ADR-0015). Defaults are 8 MiB / 4 archives for ops logs,
  64 MiB for graph compaction (or explicit), and no automatic purge for audit
  chains, graph archives, or evidence.
- Retention mutations (migration/compaction/rotation/prune) are recorded in the
  hash-chained `mission/retention.jsonl`. Never delete or edit that ledger to
  hide a failure. If the audit ledger cannot be written, compaction, migration,
  rotation, and prune must not proceed.

## Operational log rotation (D2b-2)

- Inspect `mission/trace.jsonl`, `output/gate-audit.jsonl`, their immutable
  sealed archives (`<stem>.segment-<seq:06d>.jsonl`), and
  `mission/retention.jsonl` entries (`ops_rotation`) together. Readers aggregate
  retained archives and the active segment in order.
- If rotation or archive checksums mismatch, stop mutation and preserve all
  segments. Do not split a JSONL record or remove an archive outside the
  configured ops cap. A truncated active tail is rejected on append until an
  operator resolves it; never append through a partial record.
- Automatic archive removal applies only to ops logs under
  `ops_log_keep_archives` and is audited; it never applies to audit chains,
  graph archives, or evidence. If the capped archive holds the trace header,
  the header bytes are copied into the active segment so trace queries remain
  readable.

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
- Keep raw artifacts restricted. Default retention is keep all; explicit
  `pentx storage prune --confirm` verifies SHA-256, protects referenced
  artifacts unless `--include-referenced` is explicit, downgrades affected
  findings, and records retention audit intent/result. Never manually delete
  evidence or rewrite finding references to hide a proof loss.

## After recovery

1. Run the full test suite.
2. Re-verify mandate, scope, policy, and epoch.
3. Resume in Co-Pilot, not Auto-Pilot.
4. Document the incident and the root cause.
