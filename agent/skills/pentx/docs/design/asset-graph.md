# Asset graph

## Purpose

Maintain a dynamic, replayable model of the target to support correlation,
confidence, planning, and reporting.

## Model

Node types: `Host`, `Service`, `Endpoint`, `Identity`, `Data`, `Finding`,
`Technique`, `Evidence`, `BusinessAsset`.

Edge dimensions:

- structural: `hosts`, `exposes`, `resolves_to`, `contains`;
- behavioral: `authenticates`, `reads`, `writes`, `triggers`, `depends_on`;
- contextual: `owned_by`, `impacts`, `related_to`, `observed_on`.

Each node/edge has `id`, `type`, `version`, `confidence`, `source`, `labels`,
and timestamps.

## Event application

1. Validate the event against the schema.
2. Verify `prev_hash` and canonical `hash`.
3. Check `graph_version` continuity.
4. Append to `graph-events.jsonl` and `fsync`.
5. Apply to the in-memory graph.
6. Invalidate dependent costs/decisions.

An invalid event → `Integrity-Error`; no mutation; read-only/simulation.

## Confidence

- Noisy-OR across independent sources with trust weights.
- Freshness decay by fact type.
- Conflict penalty when sources disagree.
- `min_confidence` per action; below threshold → disambiguation.
- Duplicate evidence is deduplicated by source/artifact hash.

## Invalidation

Invalidate when:

- policy version changes;
- scope/mandate changes;
- a high-impact node/edge is superseded;
- an evidence artifact is invalidated.

Invalidation removes cached costs and gate allows; it does not delete history.

## Performance

- Loading: snapshot + replay delta.
- Query: indexed by node id/type, edge endpoints/dimension.
- Target: 10k nodes / 50k edges within ADR-0012.
- Degraded mode may skip non-essential annotations; never safety checks.

## Privacy

- No secrets, credentials, tokens, or raw personal data.
- Evidence nodes reference content-addressed artifacts.
- Exports are local and redacted.

## Tests

- Event replay determinism.
- Hash corruption.
- Snapshot + delta equality.
- Confidence combination and conflict.
- Invalidation of costs/gate cache.
- 10k/50k benchmark.
- Secret scan on events/snapshots/exports.
