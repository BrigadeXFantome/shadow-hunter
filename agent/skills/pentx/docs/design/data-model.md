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

```json
{
  "evidence_id": "evd_01",
  "finding_id": "fnd_01",
  "artifact_path": "evidence/evd_01/http.txt",
  "artifact_sha256": "sha256:...",
  "tool": "nuclei",
  "tool_version": "3.x",
  "command": ["nuclei", "-u", "https://app.example.test"],
  "target": "https://app.example.test",
  "captured_at": "2026-12-15T00:05:00Z",
  "status": "Executed",
  "redaction": {"applied": true, "patterns": ["authorization", "cookie"]}
}
```

Invariants: content-addressed; no raw secrets in the report; missing artifact
cannot be `Confirmed`; default retention is keep all; deletion is only explicit,
audited, SHA-256 verified, and downgrades affected referenced confirmations
(ADR-0015).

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
