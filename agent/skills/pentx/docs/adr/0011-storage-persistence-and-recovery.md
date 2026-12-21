# ADR-0011 — Storage, persistence, and recovery

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Missions currently persist state in several JSON files without a write-ahead log
or a verified recovery procedure. A crash between a decision and an action can
leave the mission in an ambiguous state. The asset graph and approval ledger need
deterministic, tamper-evident persistence.

## Decision drivers

- No ambiguous action after a crash.
- Detect tampering and corruption.
- Deterministic replay for audit.
- Work on Termux without a database server.
- Keep writes fast and local.

## Considered options

1. **Plain JSON files.** Simple but no atomicity or integrity.
2. **SQLite only.** Good transactional support but less transparent for append
   auditing and replay.
3. **Hash-chained JSONL WAL + SQLite snapshots.** Chosen.
4. **External database.** Operational overhead and network dependency.

## Decision outcome

### Action journal (WAL)

- Every decision/action is appended to `mission/actions.jsonl` before execution
  and updated with a settlement/result event after execution.
- Each entry contains `schema_version`, `event_id`, `mission_id`, `branch_id`,
  `action_id`, `decision`, `tier`, `target`, `status`, `timestamp`, `actor`,
  `prev_hash`, and `hash`.
- Writes are atomic append + `fsync`. The file is created with `0600`.
- A single-writer file lock protects appends; read-only replay uses a consistent
  snapshot.
- The hash chain covers canonical JSON of the entry (excluding `hash`). A
  mismatch at any entry means `Integrity-Error`.
- On `Integrity-Error`, the mission MUST NOT execute further actions. It may
  enter read-only/simulation mode and notify the operator.
- Replay is idempotent: the same event ID is applied once; duplicates are
  ignored or flagged.

### Graph persistence

- `graph-events.jsonl` is append-only and hash-chained using the same rules.
- A SQLite snapshot stores the graph at `graph_version` with a checksum.
- Recovery loads the latest valid snapshot and replays later events.
- A corrupt snapshot falls back to full replay; a corrupt event log fails closed.

### Approval ledger

- The approval ledger is hash-chained and versioned (`v1`, later `v2`).
- Writes are atomic and locked; updates (use count, revoke) append a new entry
  rather than editing history.

### Retention and privacy

- Raw evidence artifacts are content-addressed and restricted.
- No secrets in the journal, graph, or snapshots.
- Retention is configurable; deletion is explicit and audited.
- Session directories are not world-readable.

## Consequences

### Positive

- Crash recovery is deterministic.
- Tampering and corruption are detectable.
- The audit trail is transparent and portable.
- No database server is required.

### Negative

- More files and a replay step.
- Hash chains add CPU overhead.
- Log growth requires compaction/retention.

### Risks

- **Partial write at the tail.** Mitigation: fsync, atomic append, and a
  truncated-tail policy that ignores an incomplete last record while preserving
  integrity of prior records.
- **Lock contention.** Mitigation: single-writer design and short critical
  sections.
- **Snapshot/event mismatch.** Mitigation: graph version and checksum; replay
  from the last valid snapshot.

## Security and operational impact

- Failure mode: integrity error → stop execution, read-only/simulation, notify.
- The operator can run a recovery command and inspect the first bad entry.
- No automatic repair that hides corruption.

## Compliance tests

- A crash between decision and action leaves a recoverable WAL entry.
- A corrupted byte in the hash chain produces `Integrity-Error`.
- Replay produces the same mission/graph state.
- Duplicate event IDs are applied once.
- Snapshot + later events equals full replay.
- Files are `0600` and contain no secrets.
- A truncated tail is handled according to the documented policy.

## Links

- [`../design/state-machines.md`](../design/state-machines.md)
- [`../ops/runbook-recovery.md`](../ops/runbook-recovery.md)
- ADR-0001, ADR-0005, ADR-0010
- Code: `mission.py`, `mission_trace.py`, `approvals.py`,
  `scripts/lib/action_journal.py`; `scripts/lib/graph_events.py` and
  `scripts/lib/graph_loader.py` (planned for S4a)
- Tests: `test_mission.py`, `test_approvals.py`,
  `scripts/tests/test_action_journal.py`; AssetGraph tests planned for S4a
