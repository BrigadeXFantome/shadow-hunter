# ADR-0007 — Confidence model

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Findings and graph facts currently carry ad hoc confidence values. There is no
consistent rule for combining independent evidence, aging stale observations, or
handling conflicting sources. This leads to false positives, stale conclusions,
and unsafe planning.

The agent needs a confidence model that is explicit, provenance-aware, and
conservative enough to gate actions.

## Decision drivers

- Reduce false positives without hiding uncertainty.
- Make confidence explainable and reproducible.
- Age evidence and penalize conflicts.
- Gate high-impact actions on sufficient confidence.
- Keep the computation cheap on ARM.

## Considered options

1. **Average or maximum of source scores.** Simple but ignores independence and
   conflicts.
2. **Bayesian network.** Expressive but expensive to calibrate and maintain.
3. **Noisy-OR with freshness and conflict adjustments.** Chosen.
4. **Manual analyst confidence only.** Accurate but not autonomous.

## Decision outcome

Confidence is a value in `[0, 1]` with provenance. It is not a probability of
business impact; business impact is a separate model (ADR-0008).

Rules:

- Combine independent evidence with noisy-OR:
  `p = 1 - Π(1 - p_i * trust_i)` where `trust_i` is the source trust weight.
- Apply a freshness decay based on the observation timestamp and the fact type.
  Decay is deterministic and policy-versioned.
- Apply a conflict penalty when independent sources disagree. The penalty is
  explicit and recorded; conflicts are surfaced in the graph and dashboard.
- Store per-fact: raw signals, source, trust, timestamp, decay, conflict state,
  and final confidence.
- Enforce `min_confidence` per action class. The baseline is:
  - `SCAN_PORT`: 0.30
  - `HTTP_PROBE`: 0.30
  - `EXPLOIT_SQLI`: 0.80
  - `EXPLOIT_RCE`: 0.90
  - `PERSISTENCE`: 0.90
- If confidence is below the threshold, the planner MUST choose a
  **Disambiguation** action (additional evidence) or suspend, not force the
  high-impact action.
- Confidence MUST NOT be inflated by repeating the same source; duplicate
  evidence is deduplicated by source identity and artifact hash.
- Confidence changes are graph events and are journaled.

## Consequences

### Positive

- Confidence is consistent, explainable, and auditable.
- Stale and conflicting evidence cannot silently dominate.
- High-impact actions require corroboration.
- The planner can choose disambiguation deliberately.

### Negative

- Requires source-trust calibration and fact-type decay configuration.
- Noisy-OR assumes approximate independence; correlated sources can still
  overstate confidence.
- More metadata in the graph.

### Risks

- **Correlated sources** could inflate confidence. Mitigation: deduplicate by
  source/artifact and cap the contribution of a single source family.
- **Decay too aggressive** could hide valid evidence. Mitigation: versioned
  policy and operator overrides with labels.
- **Thresholds too strict** could stall missions. Mitigation: disambiguation
  actions and operator review.

## Security and operational impact

- Failure mode: missing provenance or invalid confidence → treat as low
  confidence and deny high-impact actions.
- The dashboard shows confidence, freshness, and conflicts per finding.
- Reports label evidence and confidence; no fabricated certainty.

## Compliance tests

- Independent signals combine with noisy-OR.
- Duplicate evidence from the same source does not increase confidence.
- Stale evidence decays according to policy.
- Conflicting sources reduce confidence and surface a conflict.
- `EXPLOIT_SQLI` below 0.80 is not selected; a disambiguation action is chosen.
- Confidence changes are replayable from graph events.

## Links

- [`../design/asset-graph.md`](../design/asset-graph.md)
- ADR-0005, ADR-0006, ADR-0008
- Code: `risk_engine.py`, `findings_schema.py`, `scripts/lib/confidence.py`,
  `scripts/lib/asset_graph.py`, `scripts/lib/graph_ingest.py`,
  `scripts/lib/planner.py`, `scripts/lib/mission.py`
- Tests: `test_risk_engine.py`, `test_findings_schema.py`,
  `scripts/tests/test_confidence.py`, `scripts/tests/test_graph_ingest.py`,
  `scripts/tests/test_planner.py`
