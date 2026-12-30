# Data model

The canonical schemas live in [`../schemas/`](../schemas/). This document
describes the entities, relationships, and invariants.

## Mission

```json
{
  "mission_id": "msn_01",
  "target": "https://app.example.test",
  "goal": "validate authentication and access control",
  "mandate_id": "mnd_01",
  "mode": "co-pilot",
  "status": "active",
  "created_at": "2026-12-15T00:00:00Z",
  "branches": ["br_01", "br_02"]
}
```

Invariants: one active mandate; branch status is explicit; no action without a
mission state that allows execution.

## Mandate

See [`mandate.schema.json`](../schemas/mandate.schema.json). Key fields:
`mandate_id`, `mission_id`, `operator`, `goal`, `scope_roots`, `tier_limits`,
`budget`, `issued_at`, `expires_at`, `nonce`, `policy_version`, `policy_hash`,
`plan_hash`, `signature`.

Invariants: canonical JSON for signing; `plan_hash` is audit-only; signature and
expiry are checked at every gate.

## Approval ledger

`mission/approvals.jsonl` is an append-only, versioned, hash-chained ledger. The
current format is `schema_version: 2`. Each event stores a complete canonical
request snapshot so replay can verify transitions without trusting prior state:

```json
{
  "schema_version": 2,
  "type": "decision",
  "at": "2026-12-15T00:02:00Z",
  "actor": "operator",
  "prev_hash": "sha256:...",
  "hash": "sha256:...",
  "request": {
    "approval_id": "apr_01",
    "mandate_id": "mnd_01",
    "action_fingerprint": "sha256:...",
    "decision": "approve",
    "issued_at": "2026-12-15T00:01:00Z",
    "expires_at": "2026-12-15T00:16:00Z",
    "use_limit": 1,
    "used_count": 0,
    "revoked_at": "",
    "status": "approved"
  },
  "decision": {
    "approval_id": "apr_01",
    "decision_id": "dec_01",
    "decision": "approve",
    "actor": "operator",
    "decided_at": "2026-12-15T00:02:00Z"
  }
}
```

Invariants: `hash` is SHA-256 over `prev_hash` plus canonical JSON of the event
without `hash`; `prev_hash` links to the prior event (empty for genesis);
`use_limit`, `used_count`, `issued_at`, `decision`, and `revoked_at` are
canonical v2 fields. Expiry, single/multi-use limits, revocation, binding
(`mandate_id`, `action_fingerprint`, mission/scope), and hash-chain integrity
are validated fail-closed on every read, write, and gate decision.

Legacy v1 ledgers (`schema_version: 1`, `record_hash`, `requested_at`,
`max_uses`, `use_count`) are never interpreted as v2. They are rejected by
normal reads until explicitly migrated with
`migrate_ledger_v1_to_v2(path, target_path=None, *, backup=True)` (or
`ApprovalLedger.migrate_v1_to_v2`). Migration verifies the v1 chain first,
rewrites canonical v2 events and hashes, validates the result, writes
atomically with `0600`, and keeps a `.v1.bak` backup for in-place migrations by
default. Any invalid v1 chain or mixed/unknown schema versions fail closed.

## Scope root

```json
{
  "value": "app.example.test",
  "mode": "active",
  "ephemeral": false,
  "notes": "authorized web app"
}
```

Modes: `active`, `passive`, `contextual`, `out`. A root may be a hostname,
domain, wildcard, URL prefix, or CIDR when explicitly granted.

## Action profile

See [`action-profile.schema.json`](../schemas/action-profile.schema.json).
`config/destruction_policy.json` is the authoritative versioned source for
every risk action.

```json
{
  "action_id": "EXPLOIT_SQLI",
  "version": 1,
  "authorization_tier": 2,
  "reversible": true,
  "destructive": false,
  "blast_radius": "single_target",
  "compensation_required": true,
  "compensation_available": true,
  "allowed_themes": ["*"],
  "notes": "Reversible proof-of-impact exploitation with compensation."
}
```

Invariants: unknown actions and missing/corrupt profiles are refused
fail-closed; `authorization_tier` is distinct from the dynamic risk tier;
tiers 2 and 3 require compensation; tiers 0 and 1 reject destructive or
irreversible profiles; tier 3 requires destructive or irreversible behavior;
tier 0 uses `blast_radius: none` while higher tiers require a bounded non-empty
blast radius. Tier 3 profiles restrict `allowed_themes` to explicitly
authorized contexts.

## Risk budget

```json
{
  "mission_id": "msn_01",
  "branch_id": "br_01",
  "limits": {
    "requests": 5000,
    "concurrency": 4,
    "detection_score_max": 0.7,
    "destructive_potential": 0.2
  },
  "reserved": {"requests": 10, "concurrency": 1, "destructive_potential": 0.0},
  "settled": {"requests": 120, "detection_score": 0.18},
  "epoch": 7,
  "policy_version": "risk-1.0"
}
```

Invariants: `reserved + settled <= limits` at all times; every change is
journaled; epoch increments on policy/scope change.

## Graph node

```json
{
  "id": "svc_https_app",
  "type": "Service",
  "version": 4,
  "confidence": 0.92,
  "source": "nmap",
  "labels": [],
  "properties": {"port": 443, "protocol": "https"},
  "created_at": "2026-12-15T00:01:00Z",
  "updated_at": "2026-12-15T00:04:00Z"
}
```

Node types: `Host`, `Service`, `Endpoint`, `Identity`, `Data`, `Finding`,
`Technique`, `Evidence`, `BusinessAsset`.

## Graph edge

```json
{
  "id": "edge_01",
  "from": "host_app",
  "to": "svc_https_app",
  "type": "exposes",
  "dimension": "structural",
  "confidence": 0.95,
  "source": "nmap",
  "version": 2
}
```

Dimensions: `structural`, `behavioral`, `contextual`. Edge types include
`hosts`, `exposes`, `resolves_to`, `contains`, `authenticates`, `reads`,
`writes`, `triggers`, `depends_on`, `owned_by`, `impacts`, `related_to`,
`observed_on`.

## Graph event

See [`graph-event.schema.json`](../schemas/graph-event.schema.json).

```json
{
  "schema_version": "1.0",
  "event_id": "evt_01",
  "graph_version": 12,
  "mission_id": "msn_01",
  "type": "node_upserted",
  "payload": {"node": {"id": "svc_https_app", "type": "Service"}},
  "timestamp": "2026-12-15T00:04:00Z",
  "actor": "recon",
  "prev_hash": "sha256:...",
  "hash": "sha256:..."
}
```

Invariants: immutable; hash-chained; replay is deterministic; corrections are
new events.

## Evidence

Finding evidence artifact metadata stored in `findings.jsonl` (raw content is
written separately to `evidence/<sha256>.txt`, mode `0600`):

```json
{
  "artifact_sha256": "sha256:...",
  "sha256": "....",
  "artifact_path": "evidence/<sha256>.txt",
  "tool": "nuclei",
  "tool_version": "3.x",
  "command": ["nuclei", "-u", "https://app.example.test"],
  "target": "https://app.example.test",
  "timestamp": "2026-12-15T00:05:00Z",
  "captured_at": "2026-12-15T00:05:00Z",
  "mission_id": "msn_01",
  "action_id": "act_01",
  "engagement_mode": "lab",
  "redaction": {
    "applied": true,
    "patterns": ["authorization_header", "cookie_header"]
  },
  "output_truncated": false,
  "output_original_length": 128,
  "output_max_chars": 8192
}
```

Invariants:

- Content-addressed and immutable: the persisted artifact omits `raw_output`;
  the file path is derived from the SHA-256 of the bytes. Default retention is
  keep all; deletion is only explicit, audited, SHA-256 verified, and downgrades
  affected referenced confirmations (ADR-0015).
- Write verification (ADR-0016): before creating the evidence directory or
  writing bytes, every present non-empty declared hash (`artifact_sha256`,
  `sha256`, or legacy `hash`, normalized for the `sha256:` prefix and hex case)
  MUST equal the SHA-256 recomputed over the persisted content. Malformed or
  divergent declarations raise `EvidenceArtifactError` with no file or finding
  mutation. Stored artifacts use canonical `artifact_sha256 = sha256:<digest>`,
  `sha256 = <digest>`, and `artifact_path = evidence/<digest>.txt`; legacy
  hash-only artifacts remain readable and validated through the same rules.
- Fail-closed ingestion: `FindingsStore.add()` preserves the public downgrade
  contract. An invalid, missing, tampered, or hash-divergent artifact never
  yields `Confirmed`: the finding becomes `Suspected` with
  `status_reason = artifact_invalid`, raw output is stripped, no evidence file
  is written, and a bad declared hash is not silently repaired.
- Idempotent PoC refresh (ADR-0016): `set_poc()` compares the stored artifact
  digest with the refreshed canonical digest (after default truncation at
  `output_max_chars = 8192` and redaction) and compares non-derived metadata,
  ignoring hash fields, artifact paths, raw payloads, and timestamps. Identical
  valid content and metadata preserve the artifact, `timestamp`, and
  `captured_at`, avoid rewriting the evidence file, and skip `_save()` when no
  field changed. Identical content with different metadata preserves existing
  timestamps (including their absence). Changed content refreshes
  `timestamp` and `captured_at` from one current UTC clock value and removes
  stale alternate timestamp keys. Invalid candidates downgrade to `Suspected`
  (`artifact_invalid`) and are never promoted. Refresh adds no
  chain/compaction fields (`previous_digest`, `previous_sha256`, `chain`,
  `chain_truncated`, `pruned_count`).
- Versioned engagement provenance (ADR-0017): findings use
  `SCHEMA_VERSION = 3`, `LEGACY_SCHEMA_VERSION = 2`, and
  `SUPPORTED_SCHEMA_VERSIONS = (1, 2, 3)`. New writes carrying a mode store
  `schema_version: 3` and one of `ENGAGEMENT_MODES = ("client", "lab", "ctf")`
  on both the finding and its evidence artifact; values are trimmed and
  lowercased. Missing or invalid modes on a v3 finding/artifact, or any
  disagreement among finding, artifact, explicit argument, and context, raise
  `EngagementModeError` instead of selecting silently.
- Legacy compatibility: v1/v2 records remain readable, and a v2 finding and
  artifact without `engagement_mode` remain valid and may stay `Confirmed`.
  Migration does not invent or backfill a mode. Supplying an explicit mode on a
  new write or merge promotes the result to v3 and propagates it to the
  artifact; merging distinct modes raises `engagement_mode conflict`.
- Future versions fail closed: values greater than 3, booleans, non-integers,
  and versions below 1 are rejected with `SchemaVersionError` /
  `schema_version` errors during validation, migration, artifact validation,
  merge, and store loading.
- Redaction: `make_evidence_artifact()` applies the centralized redaction pass
  to raw output, `command` (string or each list/tuple element), and `target`
  before hashing and persistence. `redaction.patterns` is the sorted unique
  union of applied patterns across all three fields (including configured extra
  patterns). `redaction.applied = true` means the pass ran; an existing
  `redaction.applied = false` marker MUST be preserved and never promoted to
  `true`, and reports remain fail-closed when redaction is unverified. No raw
  secrets appear in reports.

## Evidence audit journal

Evidence lifecycle events are stored beside `findings.jsonl` in
`evidence_audit.jsonl` (`audit_journal.AUDIT_FILENAME`). This ledger is
independent of the finding schema and of `mission/retention.jsonl`: finding
schema version is `3`, while the audit journal uses
`audit_journal.SCHEMA_VERSION = 1` and a genesis previous hash of
`GENESIS_HASH = "0" * 64`.

Each line is canonical JSON with exactly these fields:

```json
{
  "schema_version": 1,
  "seq": 1,
  "event_type": "artifact_stored",
  "timestamp": "2026-12-30T00:00:00Z",
  "artifact_id": "abc123",
  "artifact_hash": "<digest>",
  "artifact_sha256": "sha256:<digest>",
  "engagement_mode": "lab",
  "result": "ok",
  "details": {},
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "<sha256 of canonical record without hash>"
}
```

Invariants:

- Append-only and hash-chained: `seq` is contiguous, `prev_hash` links each
  record to the previous canonical record hash, and `hash` is the SHA-256 of
  the canonical JSON body without `hash`. Appends hold a thread/process lock,
  use private permissions (`0600` file, `0700` directory where created), and
  fsync before reporting success. Verification rejects modified, missing,
  reordered, truncated, empty, binary, malformed, or hash-invalid records.
- Fail-closed lifecycle: store writes and refreshes append
  `artifact_stored`/`artifact_refreshed`; pruning appends
  `artifact_prune_intent`/`artifact_pruned` and
  `proposal_prune_intent`/`proposal_pruned`. A failed append or corrupt chain
  blocks the evidence mutation or deletion.
- Secret-free and bounded: audit records reject forbidden raw/secret detail
  keys including `raw_output`, `artifact_content`, `content`, `payload`,
  `poc`, `poc_request`, `poc_response`, `request`, `response`, `headers`,
  `cookies`, `token`, `password`, `secret`, `stdout`, and `stderr`; nested
  values are limited to depth 5, 64 items, and 512-character strings. Text
  fields are scanned by the findings secret detector.
- Read-only operations do not create the journal or retention ledger:
  `verify_evidence_audit()`, `verify_audit_chain()`, inventory, and store
  initialization only verify existing files when present.
- `evidence_audit.py` is the compatibility import surface; the implementation
  lives in `audit_journal.py` with typed `AuditJournalError`,
  `IntegrityError`, and `JournalWriteError`.

## Storage retention and snapshot schema

Storage classes and the single `StorageRetentionConfig` contract are normative in
ADR-0015:

- **audit:** hash-chained JSONL logs (actions, approvals, graph events, risk
  budget, modes, notifications, commands/leases, signed windows) plus
  `mission/retention.jsonl`. Authoritative, append-only, never edited in place,
  no automatic purge. Graph compaction never deletes archives.
- **derived:** SQLite snapshots and atomically replaced state/export JSON.
  Rebuildable or last-valid state; corrupt data falls back to replay only when
  integrity is provable, otherwise fails closed.
- **ops:** `mission/trace.jsonl` and `output/gate-audit.jsonl`. Bounded by
  record-boundary rotation (`ops_log_segment_bytes`, default 8 MiB) with
  immutable retained archives named `<stem>.segment-<seq:06d>.jsonl`
  (`ops_log_keep_archives`, default 4); rotation never splits a JSONL record,
  every seal/removal is audited as `ops_rotation` in `mission/retention.jsonl`,
  and readers aggregate retained archives plus the active segment in order.
- **evidence:** `findings.jsonl` references and `evidence/<sha256>.txt`.
  Immutable by default; no automatic purge. Explicit
  `pentx storage prune --confirm` verifies SHA-256, protects referenced
  artifacts unless `--include-referenced` is explicit, downgrades affected
  `Confirmed` findings to `Suspected`, removes expired unconsumed proposals, and
  records `evidence_prune_intent`/`evidence_prune_result` in the retention
  ledger.

`StorageRetentionConfig` defaults are centralized in `storage_retention.py` and
resolved with precedence CLI > env > config > default while tracking each
field's source. Defaults: `ops_log_segment_bytes = 8388608` (8 MiB),
`ops_log_keep_archives = 4`, `graph_compact_threshold_bytes = 67108864`
(64 MiB, `0` disables automatic triggering only), and
`auto_purge_audit = auto_purge_graph_archives = auto_purge_evidence = false`
(only `false` accepted). The runtime enforces this contract; invalid values fail
closed before mutation. `pentx storage status` reports effective values and
sources read-only, in text or deterministic JSON; invalid configuration exits
non-zero without mutation.

Graph snapshot schema v2 separates `snapshot_schema_version = 2` from
`GRAPH_SCHEMA_VERSION = 1`. A v2 snapshot stores `mission_id`, `graph_version`,
`last_event_hash`, checksum/anchor data, and checkpoint identity. The explicit
`migrate_snapshot_v1_to_v2` migration verifies the v1 snapshot, writes v2
atomically with `0600`, and keeps `graph-snapshot.sqlite3.v1.bak`; loading v1
never auto-migrates. Graph compaction seals immutable event segments plus a
validated snapshot/checkpoint, anchors the active tail, and never deletes
archives. Retention mutations are recorded in the hash-chained
`mission/retention.jsonl`; if that audit write fails, the operation aborts.

## Business context

See [`business-context.schema.json`](../schemas/business-context.schema.json).
Labels: `Operator-Provided`, `Model-Based-Estimate`, `Not-Quantified`.

## Cost model

See [`cost-models.schema.json`](../schemas/cost-models.schema.json). Fields:
`model_id`, `version`, `source`, `source_date`, `region`, `currency`, `unit`,
`low`, `high`, `confidence`, `assumptions`, `limitations`.

## Relationships

```text
Host 1--* Service 1--* Endpoint
Host 1--* Identity
Endpoint *--* Data
Finding *--* Evidence
Finding *--* Technique
BusinessAsset 1--* Data
Finding *--* BusinessAsset (impacts)
```

## Global invariants

- No secrets in any persisted entity.
- Every fact has provenance and confidence.
- Every mutation has a timestamp and version.
- No hard delete by default; graph facts use invalidation/supersession events,
  and explicit evidence retention prune follows ADR-0015 with SHA-256
  verification, audit intent/result, and `--confirm`.
- A business estimate always carries a source and label.
