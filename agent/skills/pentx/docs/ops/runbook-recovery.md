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
