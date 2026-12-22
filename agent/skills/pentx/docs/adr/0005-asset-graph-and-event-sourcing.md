# ADR-0005 — Dynamic asset graph and event sourcing

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current planner is largely a fixed sequence and does not maintain a durable,
queryable model of the target. Findings, services, identities, endpoints,
evidence, and uncertainty are scattered across mission files. This prevents
risk-aware planning, correlation, and replay.

The agent needs a graph that evolves with discovery, enrichment, and
correlation, and that can answer "what do we know, how sure are we, and what is
the next cheapest useful action?"

## Decision drivers

- Support 10k nodes / 50k edges within Termux memory limits.
- Replay and audit every graph change.
- Avoid a heavy external database or a network dependency.
- Make uncertainty and evidence first-class.
- Keep the planner's critical path fast.

## Considered options

1. **NetworkX in the critical path.** Convenient, but memory-heavy and slow for
   repeated replays and large graphs on ARM.
2. **Neo4j or a graph database service.** Powerful, but too heavy for Termux and
   adds an operational dependency.
3. **Custom in-memory graph + event-sourced JSONL + SQLite snapshot.** Chosen.
4. **Relational tables only.** Insufficient for traversal and path queries.

## Decision outcome

The AssetGraph is a custom in-memory graph with an append-only event log and a
SQLite snapshot. NetworkX MAY be used for optional export or offline analysis,
but MUST NOT be on the critical path.

### Graph model

Node types (minimum):

- `Host`, `Service`, `Endpoint`, `Identity`, `Data`, `Finding`, `Technique`,
  `Evidence`, `BusinessAsset`.

Edges have three dimensions:

- **Structural** — `hosts`, `exposes`, `resolves_to`, `contains`.
- **Behavioral** — `authenticates`, `reads`, `writes`, `triggers`,
  `depends_on`.
- **Contextual** — `owned_by`, `impacts`, `related_to`, `observed_on`.

Every node and edge has:

- stable `id`, `type`, `created_at`, `updated_at`, `version`;
- `confidence` and `source` provenance;
- optional `labels` (including `Operator-Provided`, `Model-Based-Estimate`,
  `Not-Quantified`);
- no secrets, credentials, tokens, or personal data beyond the minimum needed
  for the finding.

### Event sourcing

- Every mutation is a `GraphEvent` appended to `graph-events.jsonl` before it is
  applied to memory.
- Events include `event_id`, `graph_version`, `mission_id`, `type`, `payload`,
  `timestamp`, `actor`, `prev_hash`, and `hash`.
- The in-memory graph is a deterministic fold over events.
- A SQLite snapshot stores the graph at a known `graph_version`; replay applies
  only later events.
- Events are immutable. Corrections are new events (`*_invalidated`,
  `*_superseded`), not edits.
- A corrupt event or hash chain MUST produce `Integrity-Error` and stop graph
  mutation; the mission may continue only in read-only/simulation mode.

### Evolution and invalidation

- Discovery, enrichment, and correlation run iteratively; each iteration emits
  events.
- Node/edge costs are computed lazily and versioned by policy and graph version.
- A policy, scope, or high-impact evidence change invalidates dependent cached
  costs and gate decisions.
- The planner selects goals from structured `goal_selector` objects, not a
  hardcoded list.

### Safety and privacy

- No secrets in nodes, edges, events, snapshots, or exports.
- Evidence nodes reference content-addressed artifacts; they do not embed raw
  credentials.
- Access to the graph is local; no network service is required.

## Consequences

### Positive

- The graph is auditable, replayable, and memory-bounded.
- Confidence, provenance, and business context are first-class.
- The planner can query paths and costs without a heavy dependency.
- Crash recovery is deterministic.

### Negative

- The custom graph requires careful implementation and tests.
- Event sourcing adds storage and replay complexity.
- SQLite snapshots must be versioned and validated.

### Risks

- **Event log growth** on large missions. Mitigation: rotation by mission,
  snapshot compaction, and retention policy.
- **Graph inconsistency** after a partial write. Mitigation: append+fsync before
  apply, hash chain, and replay validation.
- **Over-modeling** slows delivery. Mitigation: start with the minimum node/edge
  types and add through ADRs.

## Security and operational impact

- Failure mode: integrity error → read-only/simulation; no silent graph reset.
- The dashboard shows graph size, version, confidence, and degraded state.
- Performance must be benchmarked at 10k/50k; see ADR-0012.

## Compliance tests

- Replaying the event log reproduces the same graph version and content.
- A corrupted event hash stops mutation and reports `Integrity-Error`.
- Snapshot + later events equals full replay.
- Invalidation removes stale costs and gate allows.
- No secret patterns appear in events, snapshots, or exports.
- A 10k/50k synthetic graph meets the performance targets or logs `degraded`.

## Links

- [`../design/asset-graph.md`](../design/asset-graph.md)
- [`../design/data-model.md`](../design/data-model.md)
- ADR-0006, ADR-0007, ADR-0011, ADR-0012
- Code: `scripts/lib/asset_graph.py`, `graph_events.py`, `graph_loader.py`,
  `graph_performance.py`, `benchmark_graph.py`
- Tests: `scripts/tests/test_asset_graph.py`, `test_graph_events.py`,
  `test_graph_loader.py`, `test_graph_ingest.py`,
  `test_graph_performance.py`, `test_graph_benchmark.py`, `test_mission.py`
