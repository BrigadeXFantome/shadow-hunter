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

## Graph snapshot

- Validate checksum and `graph_version`.
- If invalid, fall back to full replay.
- If replay fails, read-only graph export; no planning.

## Evidence

- Verify content hashes.
- A missing/tampered artifact invalidates the associated finding; downgrade to
  `Suspected` or remove the confirmation.
- Keep raw artifacts restricted.

## After recovery

1. Run the full test suite.
2. Re-verify mandate, scope, policy, and epoch.
3. Resume in Co-Pilot, not Auto-Pilot.
4. Document the incident and the root cause.
