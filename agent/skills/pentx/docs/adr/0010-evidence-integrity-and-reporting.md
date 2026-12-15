# ADR-0010 — Evidence integrity and reporting

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current code contains placeholder exploitation paths and a findings store
that can create findings without a replayable artifact. Reports can use
"confirmed"/"validated" language without proof. Report rendering also needs
consistent redaction and HTML escaping.

If the agent is going to act autonomously, its output must distinguish what
actually happened from what was simulated, denied, or merely suspected.

## Decision drivers

- No fabricated findings or exploit success.
- Reproducible evidence for every confirmation.
- No secrets or personal data in reports.
- Safe HTML rendering.
- Clear operator-facing status language.

## Considered options

1. **Trust tool output and report it.** Simple but unacceptable for autonomous
   use.
2. **Manual evidence review only.** Accurate but not autonomous.
3. **Evidence artifact required for `Confirmed`, with explicit statuses and
   redaction.** Chosen.
4. **No reporting of unconfirmed states.** Hides useful context and uncertainty.

## Decision outcome

A finding MUST have an evidence artifact before it can be `Confirmed`. The
artifact includes at least:

- raw output or HTTP exchange;
- SHA-256 hash;
- tool name and version;
- command/request and target;
- UTC timestamp;
- mission/action ID;
- redaction metadata.

Allowed finding/action statuses:

- `Executed` — the action ran and evidence exists.
- `Compensated` — the action ran and compensation was verified.
- `Simulated` — the action was not executed; the report says so.
- `Suspended` — the action paused for operator input.
- `Denied` — the gate refused the action.
- `Suspected` — evidence suggests a finding but confirmation is incomplete.
- `Confirmed` — evidence artifact exists and the validation criteria are met.

Rules:

- Placeholder or demo functions MUST NOT create `Confirmed` findings.
- A report MUST show the evidence reference and status; it MUST NOT upgrade a
  status for presentation.
- Redaction MUST run before persistence and before rendering, covering
  credentials, tokens, cookies, authorization headers, private keys, and
  configured patterns.
- HTML rendering MUST escape all dynamic content and MUST NOT interpolate raw
  tool output into executable markup.
- The executive summary MUST distinguish confirmed, suspected, simulated,
  denied, and not-quantified items.
- Evidence files are content-addressed and immutable; deleting evidence
  invalidates the finding.
- The report MUST NOT contain secrets even if the raw evidence artifact does;
  raw artifacts are stored with restricted permissions and referenced, not
  embedded.

## Consequences

### Positive

- Reports become defensible and reproducible.
- Simulation and denial are visible, not hidden.
- Secret leakage and HTML injection are reduced.
- The agent cannot claim success without evidence.

### Negative

- More storage and metadata.
- Some useful "maybe" findings are lower-confidence and less prominent.
- Evidence validation adds work to every finding.

### Risks

- **Evidence tampering.** Mitigation: hashes, content addressing, and restricted
  permissions.
- **Redaction misses.** Mitigation: centralized redaction, tests with known
  secret patterns, and a final report scan.
- **Over-redaction** hides useful context. Mitigation: redaction metadata and a
  secure operator-only raw view.

## Security and operational impact

- Failure mode: missing/invalid evidence → downgrade to `Suspected`, never
  `Confirmed`.
- The report scanner MUST fail closed if redaction cannot be verified.
- Operators can inspect raw evidence locally with restricted permissions.

## Compliance tests

- A finding without an artifact cannot be `Confirmed`.
- A tampered artifact hash invalidates the finding.
- A simulated action is reported as `Simulated` and never as `Executed`.
- Known secret patterns are redacted from reports.
- HTML injection payloads are escaped.
- The executive summary preserves status labels and ranges.

## Links

- [`../design/reporting.md`](../design/reporting.md)
- ADR-0004, ADR-0008, ADR-0011
- Code: `pentx_common.py`, `findings_schema.py`, `report_gen.py`,
  `mission_report.py`
- Tests: `test_findings_schema.py`, `test_report_gen.py`,
  `scripts/tests/test_evidence_integrity.py` (planned)
