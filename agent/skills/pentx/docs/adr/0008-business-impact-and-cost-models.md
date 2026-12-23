# ADR-0008 — Business impact and cost models

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current reports emphasize technical findings and can imply business impact
without a source. Operators often have better context than any model. A purely
built-in model would fabricate precision; a purely manual model would not scale.

The agent needs a hybrid, auditable way to attach business impact and cost
context to assets and findings.

## Decision drivers

- Never fabricate business impact.
- Use operator context when available.
- Make model assumptions visible.
- Support offline/Termux use.
- Keep reports defensible.

## Considered options

1. **Built-in static impact table.** Simple but often wrong and opaque.
2. **External business API only.** Accurate but adds a dependency and privacy
   risk.
3. **Hybrid local models + operator-provided context + explicit labels.**
   Chosen.
4. **No business impact.** Safe but less useful for prioritization.

## Decision outcome

The system MUST support a local `cost_models.json` with, for each model entry:

- `model_id`, `version`, `source`, `source_date`, `region`, `currency`;
- `unit` (for example, `USD/hour`, `USD/record`, `score`);
- `low`, `high`, and `confidence`;
- `assumptions` and `limitations`.

Rules:

- **Operator context has priority.** Values supplied by the operator are labeled
  `Operator-Provided` and override model estimates for the same asset/scope.
- Model-derived values are labeled `Model-Based-Estimate` and MUST include the
  model ID, version, source date, and range.
- If no reliable mapping exists, the value is `Not-Quantified`. The system MUST
  display that label rather than invent a number.
- Impact is attached to `BusinessAsset` and `Data` nodes, not to raw findings
  directly. A finding inherits impact through graph edges and records the path.
- The planner uses impact as one cost/value input; it MUST NOT let a high
  business impact justify a Tier 3 action without the destruction controls.
- Reports show ranges (`low`–`high`) and the source/label. The executive summary
  shows assumptions and data gaps.
- Models are versioned; changing a model invalidates dependent cost cache
  entries.
- When a cost or business-impact input is missing or cannot be evaluated, the
  planner never fabricates a number. Missing impact stays `Not-Quantified` and
  planning falls back to the deterministic greedy baseline with
  `degraded=true` and an explicit `fallback_reason` (`cost_unavailable` when a
  cost provider/model fails). The fallback is logged and preserves mandate,
  scope, budget, evidence, and approval checks.
- The system MUST NOT send target-identifying data to an external service by
  default.

## Consequences

### Positive

- Business context is transparent and defensible.
- Operators can supply context without editing code.
- Reports distinguish facts from estimates.
- The planner can prioritize by value without inventing precision.

### Negative

- More configuration and operator input.
- Ranges are less satisfying than a single number.
- Model maintenance is required.

### Risks

- **Operator overconfidence** in a rough estimate. Mitigation: labels, ranges,
  and source dates.
- **Stale models** could mislead. Mitigation: versioning and data-gap warnings.
- **Privacy leakage** through external models. Mitigation: local-first and
  explicit opt-in.

## Security and operational impact

- Failure mode: missing model/context → `Not-Quantified`; never block a safe
  action solely because impact is unknown, but do not invent value.
- The dashboard and report show labels and sources.
- No secrets or personal data in cost models.

## Compliance tests

- Operator-provided value overrides a model estimate and is labeled correctly.
- A model estimate includes source, date, region, and range.
- An unmapped asset is `Not-Quantified`, not zero.
- A model version change invalidates cached costs.
- Missing cost/model inputs yield `Not-Quantified` and a logged degraded greedy
  fallback, never an invented cost or impact.
- Degraded fallback keeps mandate, scope, budget, evidence, and approval checks
  intact.
- Reports never show a model estimate without its label.
- No external call is made by default.

## Links

- [`../design/reporting.md`](../design/reporting.md)
- ADR-0006, ADR-0007, ADR-0010
- Code: `report_gen.py`, `mission_report.py`,
  `scripts/lib/business_impact.py` (planned), `config/cost_models.json` (planned)
- Tests: `test_report_gen.py`, `scripts/tests/test_business_impact.py` (planned),
  `scripts/tests/test_degraded_fallback.py`, `scripts/tests/test_planner.py`.
