# ADR-0015 — Storage retention, compaction, and configuration contract

- **Status:** Accepted
- **Date:** 2026-12-26
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Mission storage grows without a policy. Hash-chained JSONL logs (action
journal, approvals, graph events, risk budget, mode transitions, notifications,
command/lease audits, signed windows), operational traces, and content-addressed
evidence have no rotation, compaction, or retention mechanism. The graph SQLite
snapshot is schema version 1 and its schema version is coupled to
`GRAPH_SCHEMA_VERSION`; there is no explicit migration path or compaction
checkpoint metadata. This is risk R-11.

Deleting or rewriting storage naively would break auditability, deterministic
replay, evidence integrity, and recovery. Conversely, hard-coding thresholds in
business logic would make behavior untestable with small fixtures, hide active
limits from the operator, and create inconsistent validation and precedence.
D2 is split into:

- **D2a (this ADR, documentation only):** normative storage classes, retention
  policy, SQLite snapshot schema v2, compaction/migration semantics, and the
  single `StorageRetentionConfig` configuration contract. Merged into `main`
  via PR #69 (`7746dad`).
- **D2b-1 (implemented, merged via PR #70 `3e5eba3`):** `StorageRetentionConfig`
  module, graph SQLite schema v2 and explicit migration, checkpointed graph
  compaction.
- **D2b-2 (implemented, merged via PR #71 `4136d0a`):** bounded
  operational-log rotation, audited evidence pruning, and the `pentx storage`
  operator CLI.

D2a introduced no runtime code, CLI behavior, configuration file, or test. The
validated thresholds are: operational logs rotate at **8 MiB** with **4**
archived segments kept; graph compaction runs at **64 MiB** or on explicit
operator request and never deletes archives; audit chains, graph archives, and
evidence have **no automatic purge** by default.

## Decision drivers

- Preserve hash-chain, checkpoint, evidence, and snapshot integrity on every
  retention operation; fail closed on any doubt.
- Make every retention threshold and safety flag visible, testable, and
  overridable through one configuration contract, with no threshold hard-coded
  in business logic.
- Keep audit chains, graph archives, and evidence under explicit operator
  control; no silent deletion or corruption-hiding repair.
- Provide deterministic SQLite schema migration with backup and rollback.
- Bound operational logs and graph growth without weakening replay or audit.
- Keep the runtime local, standard-library-first, and Termux-compatible.
- Preserve ADR-0012 performance budgets and ADR-0011/ADR-0010 safety
  invariants.

## Considered options

1. **Hard-code thresholds in each storage module.** Minimal initial work, but
   impossible to tune safely, impossible to test with small fixtures, and hides
   active values from the operator. Rejected.
2. **Use independent module-specific environment variables.** Avoids literals
   but duplicates defaults, precedence, parsing, and validation across modules;
   status output cannot reliably report sources. Rejected.
3. **Centralize defaults, resolution, validation, and source tracking in one
   `StorageRetentionConfig` contract.** Chosen. Business logic consumes only a
   resolved configuration object; `pentx storage status` reports effective
   values and per-field sources.
4. **Introduce an external database or retention daemon.** Stronger centralized
   management, but violates the no-server/Termux-first constraint and weakens
   the transparent hash-chained JSONL audit model. Rejected.

## Decision outcome

Adopt a single configuration contract (`StorageRetentionConfig`), explicit
storage classes, checkpointed graph compaction, an explicit SQLite snapshot v2
migration, and audited retention/purge operations. All numeric thresholds and
retention safety flags are defined once in `DEFAULT_STORAGE_RETENTION_CONFIG`
in `scripts/lib/storage_retention.py` (created by D2b-1). Storage, graph,
evidence, rotation, compaction, and CLI code MUST consume the resolved object;
they MUST NOT embed or compare literal retention thresholds. Tests MAY supply an
explicit configuration object with small values.

### Storage classes and policy

| Class | Artifacts | Authority and retention rule |
|---|---|---|
| **audit** | Hash-chained JSONL: `mission/actions.jsonl`, `approvals.jsonl`, risk budget, mode ledger, notifications, `commands.jsonl`/`leases.jsonl`, signed windows; plus the retention audit ledger `mission/retention.jsonl` | Authoritative append-only evidence. MUST NOT be edited in place or automatically purged. Audit chains other than `graph-events.jsonl` are not rotated or compacted in D2b. `graph-events.jsonl` is the one audit chain eligible for automatic/manual checkpointed compaction under the graph rules below; its archives MUST NOT be deleted by compaction. |
| **derived** | `mission/graph/graph-snapshot.sqlite3`, `graph-export.json`, atomic state/execution/coverage/session/target-profile snapshots | Rebuildable or atomically replaced state. Last valid snapshot is retained; a corrupt snapshot falls back to replay or fails closed. No automatic deletion of required mission state. |
| **ops** | `mission/trace.jsonl`, `output/gate-audit.jsonl` | Non-chained operational logs. Bounded by rotation with `ops_log_segment_bytes` (default 8 MiB) and `ops_log_keep_archives` (default 4) per active log. Rotation MUST occur at complete JSONL record boundaries and MUST NOT split a record. Readers MUST aggregate retained archives and the active segment in chronological order. When a configured archive cap is exceeded, only the oldest **ops** archive may be removed, and every seal/removal MUST be recorded in `mission/retention.jsonl`. This automatic removal rule MUST NOT apply to any other class. |
| **evidence** | Finding references (`findings.jsonl`, phase stores) and `evidence/<sha256>.txt` artifacts | Content-addressed proof. Default is retain all; automatic purge is forbidden. Deletion is only through explicit operator `pentx storage prune --confirm` and is audited. Referenced evidence MUST NOT be removed unless explicitly requested; before removal, affected `Confirmed` findings MUST be downgraded to `Suspected`. A missing or tampered artifact still invalidates confirmation on verification. |
| **ephemeral proposals** | `mission/mode-proposals/*.json` | Expired unconsumed proposal envelopes may be removed only by explicit audited prune, never automatically. |

Additional binding rules:

- `mission/retention.jsonl` is a hash-chained, append-only, `0600` audit ledger
  for retention actions (ops segment seal/removal, graph compaction/checkpoint,
  snapshot migration, evidence prune intent/result). It is itself in the
  **audit** class and MUST NOT be auto-purged. If it cannot be written
  durably, the associated rotation, compaction, migration, or deletion MUST NOT
  proceed.
- No retention operation may hide corruption, rewrite a chain middle, or
  silently repair a bad record. `Integrity-Error` semantics from ADR-0011
  remain unchanged.
- All new storage artifacts and directories MUST use restrictive permissions
  (`0600` files, `0700` directories), atomic writes (`temp + fsync + rename`),
  and single-writer locks where mutation is possible.

### `StorageRetentionConfig` contract

`StorageRetentionConfig` is the sole normative vocabulary for retention
thresholds and purge policy. It is an immutable value object with these fields:

| Field | Default | Unit | Validation and behavior |
|---|---:|---|---|
| `ops_log_segment_bytes` | `8388608` (8 MiB) | bytes | Strict integer `> 0`. Active ops segment is rotated when it reaches the threshold at a record boundary. |
| `ops_log_keep_archives` | `4` | count | Strict integer `>= 0`. Maximum sealed archives retained per ops log; active segment is not counted. Oldest ops archive beyond the cap may be removed during rotation and MUST be audited. |
| `graph_compact_threshold_bytes` | `67108864` (64 MiB) | bytes | Strict integer `>= 0`. Active graph log size that triggers compaction at the next safe boundary; `0` disables automatic triggering only, never explicit compaction. Compaction NEVER deletes archives. |
| `auto_purge_audit` | `false` | bool | Only `false` is accepted in D2b. Attempting `true` fails closed until a superseding ADR. |
| `auto_purge_graph_archives` | `false` | bool | Only `false` is accepted in D2b; graph compaction never deletes archives and automatic archive purge is forbidden. |
| `auto_purge_evidence` | `false` | bool | Only `false` is accepted in D2b; evidence purge is explicit/audited only. |

The following defaults are the validated policy values and MUST appear exactly
in `DEFAULT_STORAGE_RETENTION_CONFIG`; the MiB values are IEC binary units
(`1 MiB = 1,048,576` bytes). Validation ceilings (`MAX_RETENTION_BYTES`,
`MAX_RETENTION_ARCHIVES`) and all other validation constants are exported and
centralized in `storage_retention.py`, never in business logic. Their concrete
numeric values are fixed and tested in D2b-1 as non-configurable implementation
limits; they are not policy defaults and cannot override the validated defaults
above.

**Resolution order and source tracking.** Resolution is deterministic and
returns both effective values and the source of each field. Precedence is:

```text
CLI overrides  >  environment variables  >  config file  >  defaults
```

The source labels are exactly `cli`, `env`, `config`, and `default`:

- **defaults:** `DEFAULT_STORAGE_RETENTION_CONFIG`.
- **config file:** optional strict JSON object at
  `agent/skills/pentx/config/storage_retention.json`; a different path may be
  supplied by `PENTX_STORAGE_RETENTION_CONFIG` or `--config`, with `--config`
  taking precedence over the environment path. Keys MUST be exact
  field names; unknown keys, duplicate keys, non-object roots, non-integer
  numeric values, strings, floats, `null`, and invalid UTF-8/JSON fail closed.
  If an explicit path is configured and missing/unreadable, resolution fails
  closed; if the default path is absent, defaults apply. Config is
  operator-controlled local configuration and MUST NOT be read from mission
  output, evidence, target data, or logs.
- **environment variables:** one variable per field, named
  `PENTX_STORAGE_RETENTION_<FIELD_UPPER_SNAKE>`
  (`PENTX_STORAGE_RETENTION_OPS_LOG_SEGMENT_BYTES`,
  `PENTX_STORAGE_RETENTION_OPS_LOG_KEEP_ARCHIVES`,
  `PENTX_STORAGE_RETENTION_GRAPH_COMPACT_THRESHOLD_BYTES`,
  `PENTX_STORAGE_RETENTION_AUTO_PURGE_AUDIT`,
  `PENTX_STORAGE_RETENTION_AUTO_PURGE_GRAPH_ARCHIVES`,
  `PENTX_STORAGE_RETENTION_AUTO_PURGE_EVIDENCE`). Env byte values use the
  same strict decimal/binary-suffix grammar as CLI byte flags, and env counts
  use plain non-negative decimal integers. A variable that is present with an
  empty or malformed value fails closed; booleans accept only exact lowercase
  `true`/`false` (and `true` is rejected for auto-purge flags in D2b).
- **CLI overrides:** explicit flags on storage commands override environment
  and config (`--ops-log-segment-bytes`, `--ops-log-keep-archives`,
  `--graph-compact-threshold-bytes`, plus `--config PATH`). Byte thresholds
  accept canonical non-negative decimal bytes or a strict integer with binary
  suffix `KiB`, `MiB`, or `GiB`; counts are plain non-negative decimal
  integers. Floats, negative numbers, signs, whitespace ambiguity, unknown
  suffixes, and non-canonical forms fail closed. Auto-purge flags have no
  enabling CLI override in D2b.

**Fail-closed validation.** Every layer that supplies a value MUST be parsed
and validated independently before merging, even if a higher-precedence layer
overrides the field. Any invalid supplied value, unknown key, duplicate key,
wrong type, boolean used as integer, non-finite/float value, negative value,
zero `ops_log_segment_bytes`, out-of-range value, missing explicitly configured
file, or unsafe `true` auto-purge flag raises a typed
`StorageRetentionConfigError` and aborts the command before any lock, append,
rotation, compaction, migration, or deletion. There is no silent fallback to
defaults and no silent coercion. Error messages identify the field, layer, and
safe reason without echoing secrets.

**Consumers.** `pentx storage status`, `compact`, `prune`, automatic ops-log
rotation, graph compaction, evidence retention, and snapshot maintenance MUST
all resolve through the same contract. Business modules MUST receive the
resolved configuration object (or explicit immutable policy values originating
from it); CLI parsing alone determines CLI source labels.

**Status display.** `pentx storage status` MUST be read-only. On valid
configuration it MUST display every field with its effective normalized value,
human-readable binary unit for byte fields, and source label, for example:

```text
ops_log_segment_bytes            8388608 (8 MiB)       [default]
ops_log_keep_archives            4                     [default]
graph_compact_threshold_bytes    67108864 (64 MiB)     [default]
auto_purge_audit                 false                 [default]
auto_purge_graph_archives        false                 [default]
auto_purge_evidence              false                 [default]
```

Machine-readable JSON output MUST expose the same effective values and a
`source` per field; it MUST NOT mutate any storage. On invalid configuration,
`status` MUST fail with a non-zero exit code and the typed error instead of
showing defaults.

### Operational log rotation (ops class)

- `mission/trace.jsonl` and `output/gate-audit.jsonl` are bounded independently
  using `ops_log_segment_bytes` and `ops_log_keep_archives`.
- Rotation MUST preserve every complete JSONL record exactly once across the
  retained archives plus the active segment. A partial final write follows the
  existing truncated-tail policy and is never counted as a complete record.
- Sealed archives are immutable, numbered monotonically, checksummed in the
  retention audit record, and included by existing consumers in chronological
  order. Reports and observation projections MUST remain compatible with
  archived segments and retain aggregate counts/latest decisions.
- Automatic archive removal under the configured `ops_log_keep_archives` cap
  is permitted only for ops logs and MUST be preceded or accompanied by a
  durable retention audit record. Failure to record audit metadata aborts the
  removal.
- No threshold literal (including 8 MiB or 4) may appear in rotation logic;
  only the resolved configuration fields may be used.

### Graph snapshot schema v2 and explicit migration

- Introduce `SNAPSHOT_SCHEMA_VERSION = 2`, independent of
  `GRAPH_SCHEMA_VERSION` (which remains `1` in D2b unless separately changed).
  A v2 snapshot MUST persist both versions, `mission_id`, `graph_version`,
  `last_event_hash`, checksum/anchor data, and compaction checkpoint identity.
- `migrate_snapshot_v1_to_v2` is an explicit offline/operator migration. It
  MUST verify the complete v1 snapshot checksum, metadata, and event anchor,
  write a validated v2 snapshot atomically with `0600`, and preserve a
  `graph-snapshot.sqlite3.v1.bak` backup by default. On any mismatch or write
  failure it MUST leave the source intact and fail closed.
- Loading a v1 snapshot MUST NOT auto-migrate or mutate it. v1 remains readable
  through fallback until migrated; new writes after D2b use v2.
- A corrupt v2 snapshot falls back to full replay when event integrity can be
  proven; otherwise loading fails closed/read-only. No silent repair.

### Graph compaction and checkpoints

- Graph events remain the authoritative chain. Compaction creates a sealed,
  immutable event segment plus a validated v2 snapshot and hash-chained
  checkpoint/manifest recorded in `mission/retention.jsonl`, then starts an
  active tail anchored on the checkpoint. The snapshot/checkpoint/tail MUST
  reconstruct the same canonical graph as full replay.
- Compaction runs automatically at the resolved
  `graph_compact_threshold_bytes` threshold at a safe boundary, or explicitly
  via `pentx storage compact --confirm`. `0` disables automatic triggering only.
- Compaction MUST NOT delete, truncate, or rewrite sealed archives. Archive
  removal, if exposed later via explicit `prune`, requires `--confirm`,
  verified snapshot/checkpoint/segment checksums, an explicit retention audit
  record, and MUST NEVER be triggered by configuration or threshold.
- Crash-safe ordering MUST retain a recoverable state after every step:
  validate source, write/verify snapshot v2, seal/verify archive segment, durably
  record checkpoint, then switch the active tail under a single-writer lock.
  A crash MUST leave either the old or new recoverable chain, never a silent
  gap or duplicate event.
- Missing or mismatched retained archives, checkpoints, or snapshots fail
  closed; archives explicitly marked pruned are accepted only when the
  retention audit ledger proves the prune and the remaining snapshot/checkpoint
  verifies.

### Evidence and prune audit

- Default retention for evidence is keep all. No size, age, or boolean
  configuration may trigger automatic evidence deletion.
- `pentx storage prune --confirm` MUST compute a deterministic
  inventory of referenced vs orphan artifacts, verify SHA-256 before any
  removal, refuse to delete referenced artifacts unless explicitly requested,
  downgrade affected `Confirmed` findings to `Suspected`, and journal
  intent/result in `mission/retention.jsonl`. Recovery from a crash between
  steps MUST be fail-closed and idempotent.
- A failed audit write prevents deletion. Missing or tampered artifacts remain
  invalidating for `Confirmed` findings per ADR-0010.

### D2b implementation scope

- **D2b-1:** `scripts/lib/storage_retention.py` (defaults, validation,
  precedence, source tracking, types, and the shared hash-chained
  `mission/retention.jsonl` audit-ledger helper), `graph_loader.py` (snapshot
  v2, migration, validation), `graph_events.py`/compaction coordinator
  (segmented chain, checkpoints), and integration in
  `graph_ingest.py`/`mission.py`.
- **D2b-2:** ops-log rotation and reader compatibility in `mission_trace.py`,
  `risk_gate.py`, `mission_report.py`, and `observation_service.py`; evidence
  inventory/prune in `findings_schema.py`/`pentx_common.py` using the shared
  retention audit ledger; `pentx storage status|compact|prune` CLI;
  expire-proposal cleanup.
- **Deferred:** generic segmented rotation of the other audit JSONL chains is
  proposed for a possible D2c and requires checkpoint/backup rules before
  implementation.

### Implementation status

D2a is documentation-only and merged into `main` via PR #69 (`7746dad`).

D2b-1 is merged into `main` via PR #70 (`3e5eba3`, squash of `d14a901` +
`954eb4c`): `StorageRetentionConfig` with defaults, strict validation,
precedence, source tracking, and a shared hash-chained
`mission/retention.jsonl` audit ledger; graph SQLite snapshot schema v2 with v1
read compatibility, explicit migration and `.v1.bak` backup; checkpointed graph
compaction with immutable archives and crash-safe resume. Validation at merge
covered 1263 tests, 87.8% coverage, `ruff`/`mypy`/`bandit -lll`/`compileall`,
both benchmarks, and `test_docs_consistency`. See
`scripts/lib/storage_retention.py`, `graph_loader.py`, `graph_events.py`,
`graph_compaction.py`, `graph_ingest.py`, and `mission.py`, plus
`tests/test_storage_retention.py`, `test_graph_loader.py`,
`test_graph_events.py`, and `test_graph_compaction.py`.

D2b-2 is merged into `main` via PR #71 (`4136d0a`, squash of `0e72d13` +
`1b400a3`): bounded record-boundary rotation for `mission/trace.jsonl` and
`output/gate-audit.jsonl` with immutable `<stem>.segment-<seq:06d>.jsonl`
archives, checksummed in `ops_rotation` retention-audit records, plus aggregate
readers in `MissionTrace`/`load_trace`, `GateAudit`, mission report counts, and
read-only observation projections. Trace-header preservation keeps archived
trace queries readable when the header segment is removed at the archive cap.
Evidence inventory/prune verifies SHA-256 before mutation, protects referenced
artifacts unless `--include-referenced` is explicit, downgrades affected
`Confirmed` findings to `Suspected`, records
`evidence_prune_intent`/`evidence_prune_result`, and removes expired unconsumed
mode proposals. `pentx storage status|compact|prune` is available with
read-only status, strict config/source reporting, `--confirm` on mutations,
deterministic JSON, and typed errors (exit 1). Active ops-log appends avoid a
per-record fsync so the ADR-0012 gate budget is preserved; archive writes,
rotation rewrites, and retention-ledger records are fsynced/atomic. Validation
at merge: 1280 tests OK, 87.6% global coverage (93.4% safety), `compileall`,
targeted `pyflakes`, `test_docs_consistency`, and `git diff --check` pass; CI
PR #71 was 7/7 green (quality/mypy, CodeQL, analyze, Python 3.11–3.14);
`benchmark_planner.py` passes, while `benchmark_graph.py` awaits a clean-device
run (load+plan p95 exceeds the budget under thermal throttling, reproduced on
baseline `3e5eba3`). Local `ruff` was unavailable and local `mypy` hit an
internal environment error; CI quality/mypy passed after the `1b400a3` fixes.
D2 is complete; D2c (generic rotation of other audit chains) is deferred.

## Consequences

### Positive

- Thresholds and purge flags have one visible, testable source of truth with
  per-field provenance in `pentx storage status`.
- Operational logs become bounded; graph logs gain safe, checkpointed
  compaction while preserving archives; audit chains and evidence remain under
  explicit operator control.
- Snapshot schema versioning is decoupled from graph schema versioning and has
  an explicit backed-up migration path.
- Evidence pruning, if performed later, is auditable and cannot silently keep a
  `Confirmed` finding whose proof was deleted.
- Small test configurations can exercise rotation/compaction boundaries without
  allocating 8 MiB or 64 MiB fixtures.

### Negative

- Configuration adds a new resolution/validation surface; invalid config now
  blocks storage operations instead of falling back to defaults.
- Rotation adds segment files and requires readers to aggregate archives.
- Compaction and migration add crash-recovery ordering, checkpoints, and
  additional tests; v1 snapshots require an operator migration to v2.
- Popular thresholds are operator-visible but cannot enable automatic purge of
  audit, graph archives, or evidence.

### Risks

- **Configuration masks a safety default.** Mitigation: defaults live in one
  frozen object; all supplied layers are validated; `true` auto-purge values
  are rejected; status shows source labels; tests cover precedence and
  invalid overrides.
- **Business logic still hard-codes a threshold.** Mitigation: D2b review and
  tests MUST show rotation/compaction behavior changes with tiny configured
  values, and status/config tests MUST cover every threshold; no numeric
  literal is permitted outside the centralized defaults/validation module.
- **Crash during rotation or compaction creates gaps/duplicates.** Mitigation:
  record-boundary rotation, atomic writes, durable ordering
  (snapshot → archive → checkpoint → tail), single-writer locks, crash
  injection tests, and fail-closed loaders.
- **Ops archive removal loses telemetry.** Mitigation: only ops class is
  bounded, removals are recorded in the hash-chained retention audit ledger,
  and the cap is visible in status.
- **Pruning referenced evidence destroys proof.** Mitigation: explicit
  confirmation, opt-in inclusion, SHA-256 verification, mandatory downgrade to
  `Suspected`, audit intent/result, and default no-purge.
- **Snapshot migration corrupts v1.** Mitigation: verify v1 chain/checksum
  before conversion, write v2 atomically, keep `.v1.bak`, leave source intact
  on failure, and never auto-migrate on load.

## Security and operational impact

- Threat model impact: retention config is local operator configuration, not
  mission/target data; it cannot disable chain verification, evidence
  confirmation, or automatic-purge prohibitions. Retention operations write an
  audit ledger and remain constrained by `0600`/`0700`, atomic writes, and
  single-writer locks. No secrets are written to config, manifests, checkpoints,
  status output, or audit records.
- Failure mode and fail-closed behavior: any invalid config value, missing
  explicitly configured file, ambiguous input, unsafe auto-purge value,
  audit-ledger failure, checksum mismatch, missing retained archive, crash
  ambiguity, or migration verification failure aborts before mutation and
  reports a typed error. No automatic fallback to defaults or silent repair.
- Operator-visible changes (D2a/D2b-1/D2b-2): D2a introduced no CLI or runtime
  change. D2b-1 adds the runtime configuration contract, ledger, snapshot v2
  migration, and graph compaction, with `graph-snapshot.sqlite3.v1.bak` on
  migration. D2b-2 adds bounded ops rotation, evidence prune/expired-proposal
  cleanup, and `pentx storage status|compact|prune`: `status` is read-only and
  reports active thresholds/policy/sources; `compact` and `prune` require
  `--confirm` and audit mutations in `mission/retention.jsonl`.
- Migration and rollback (D2a/D2b-1/D2b-2): D2a did not rewrite any JSONL chain.
  D2b-1 makes v1 snapshots readable without auto-migration, migrates explicitly
  with a `.v1.bak` rollback backup, and activates threshold graph compaction
  (operators can raise thresholds or set `graph_compact_threshold_bytes` to `0`
  to disable automatic triggering only). Reverting D2b-1 leaves old snapshots
  and archives readable only if they do not rely on v2 checkpoints; operators
  SHOULD retain backups/archives and the audit ledger during rollout. D2b-2
  activates bounded ops rotation using only the resolved configuration; sealed
  ops archives are immutable and only the oldest ops archive may be removed at
  the configured cap. Evidence deletion remains explicit (`prune --confirm`) and
  never automatic; reverting D2b-2 leaves archived segments readable by
  aggregate readers and preserves the audit ledger.

## Compliance tests

D2b implementation tests MUST cover before the decision is considered
implemented. D2b-1 landed configuration, snapshot/migration, and graph
compaction coverage; D2b-2 adds ops rotation, evidence prune, and CLI coverage
in `test_storage_retention.py`, `test_evidence_integrity.py`,
`test_storage_cli.py`, and existing mission/observation/report suites.

- **Configuration contract** in `scripts/tests/test_storage_retention.py`:
  exact defaults (`8 MiB`, `4` archives, `64 MiB`, all auto-purge flags
  `false`); precedence CLI > env > config > default per field including partial
  overrides; per-field source labels in resolved config and `status` output;
  strict parsing of bytes suffixes and booleans; rejection of unknown/duplicate
  keys, wrong types, booleans-as-integers, floats/non-finite values, negative
  or zero segment size, out-of-range values, missing explicit config paths,
  malformed/empty env vars, and `true` auto-purge flags; failed resolution
  performs no storage mutation; status is read-only and fails closed on invalid
  config.
- **No hard-coded thresholds:** rotation and compaction tests use tiny explicit
  configured values and prove behavior follows them; static/review checks
  confirm retention literals exist only in centralized defaults/validation.
- **Ops rotation** in `scripts/tests/test_storage_retention.py` and
  mission/observation/report tests: rotation at complete record boundaries
  (never split JSONL), checksummed archives, cap removes only oldest ops archive
  and writes retention audit, aggregate readers preserve counts/latest
  decisions across archives, failure to write audit prevents removal.
- **Snapshot/migration** in `scripts/tests/test_graph_loader.py`: v2 schema
  separates snapshot and graph schema versions; v1 read does not auto-migrate;
  explicit migration produces equivalent graph, `.v1.bak` backup, atomic
  `0600` output, and leaves source untouched on corruption/mismatch; corrupt v2
  falls back only when replay integrity is provable.
- **Graph compaction/checkpoints** in `scripts/tests/test_graph_loader.py`,
  `test_graph_events.py`, and new compaction tests: automatic threshold and
  explicit modes, `0` disables auto only, snapshot+tail and snapshot+checkpoint
  reconstruct full replay, archive retention (compaction never deletes),
  crash injection at each ordering boundary, concurrent-writer rejection,
  missing/mismatched archive/checkpoint fail-closed behavior.
- **Ops/evidence/prune** tests: explicit ops cap auditing; evidence inventory
  deterministic; orphan deletion audits intent/result and verifies SHA-256;
  referenced evidence refuses deletion unless explicitly included and downgrades
  `Confirmed` to `Suspected`; failed audit write prevents deletion; evidence
  auto-purge remains impossible.
- **CLI** tests for `pentx storage status|compact|prune`: read-only status,
  source labels, invalid config non-zero exit, `--confirm` requirement,
  deterministic JSON output, no secrets, no mutation on failure; docs updated.
- **Performance and documentation guards:** ADR-0012 graph/planner/gate budgets
  unchanged; all D2b docs updated; `scripts/tests/test_docs_consistency.py`
  passes.

## Links

- [ADR-0005](0005-asset-graph-and-event-sourcing.md)
- [ADR-0010](0010-evidence-integrity-and-reporting.md)
- [ADR-0011](0011-storage-persistence-and-recovery.md)
- [ADR-0012](0012-performance-and-benchmark-policy.md)
- [French summary](../plan/adr-0015-summary.md)
- [Architecture](../design/architecture.md)
- [Data model](../design/data-model.md)
- [Asset graph](../design/asset-graph.md)
- [Recovery runbook](../ops/runbook-recovery.md)
- [Testing](../dev/testing.md)
- [Plan](../plan/README.md)
- D2b-1 code (merged, PR #70 `3e5eba3`): `scripts/lib/storage_retention.py`,
  `scripts/lib/graph_loader.py`, `scripts/lib/graph_events.py`,
  `scripts/lib/graph_compaction.py`, `scripts/lib/graph_ingest.py`,
  `scripts/lib/mission.py`, and pass-through retention options in
  `scripts/pentx.py`
- D2b-2 code (merged, PR #71 `4136d0a`): ops rotation
  in `scripts/lib/storage_retention.py`, `mission_trace.py`, `risk_gate.py`,
  `mission_report.py`, and `observation_service.py`; evidence
  inventory/prune and expired-proposal cleanup in
  `scripts/lib/autonomy_mode.py`/`pentx_common.py`; storage CLI in
  `scripts/lib/storage_cli.py` and `scripts/pentx.py`
- D2b-1 tests: `scripts/tests/test_storage_retention.py`,
  `scripts/tests/test_graph_loader.py`, `scripts/tests/test_graph_events.py`,
  `scripts/tests/test_graph_compaction.py`
- D2b-2 tests: `scripts/tests/test_storage_retention.py` (ops/read-only ledger),
  `scripts/tests/test_evidence_integrity.py`,
  `scripts/tests/test_storage_cli.py`, and mission/observation/report suites
