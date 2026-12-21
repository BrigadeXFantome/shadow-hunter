# Reporting and evidence

## Purpose

Produce defensible, redacted, evidence-backed reports for technical and business
audiences, without upgrading uncertainty into fact.

## Evidence model

A `Confirmed` finding requires:

- raw artifact (output/HTTP exchange);
- SHA-256;
- tool and version;
- command/request and target;
- UTC timestamp;
- mission/action ID;
- redaction metadata.

Artifacts are content-addressed and stored with restricted permissions.

## Statuses

Finding statuses are `Suspected` and `Confirmed`; a `Confirmed` finding still
requires its replayable artifact. Action outcomes are `Executed`, `Compensated`,
`Simulated`, `Suspended`, `Denied`, and `Compensation-Failed`. The report must
preserve both sets of labels; it must not relabel for presentation or collapse
an action outcome into a finding status.

`ActionResult.to_dict()` exposes the canonical `outcome`, and the Mission
Control summary renders an `## Action Outcomes` count table plus the outcome in
the OODA timeline. Persisted legacy action history falls back to deriving the
outcome from status, compensation, dry-run, and decision metadata.

## Redaction

- Apply before persistence and rendering.
- Patterns: authorization headers, cookies, tokens, passwords, private keys,
  configured secrets.
- The final report is scanned; if redaction cannot be verified, fail closed.
- Raw evidence remains local and restricted; the report references it.

## HTML safety

- Escape all dynamic content.
- Do not interpolate raw tool output into executable markup.
- Use a small, reviewed rendering path; no template injection.
- Links to evidence are local/relative and access-controlled.

## Executive summary

One page, print-ready HTML; PDF optional. Includes:

- scope and authorization summary;
- confirmed findings and evidence status;
- suspected/simulated/denied items;
- business impact labels and ranges;
- data gaps and `Not-Quantified` items;
- assumptions and limitations.

## Business impact

- `Operator-Provided` overrides model estimates.
- `Model-Based-Estimate` includes source, date, region, range.
- `Not-Quantified` is explicit; never zero by default.

## Tests

- No evidence → not `Confirmed`.
- Tampered hash → invalid.
- Simulated → labeled.
- Secret patterns absent.
- HTML payload escaped.
- Exec summary labels/ranges preserved.
- Redaction failure → fail closed.
