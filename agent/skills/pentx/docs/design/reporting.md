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
- engagement mode (`client`, `lab`, or `ctf`) for schema v3 records;
- redaction metadata.

Artifacts are content-addressed and stored with restricted permissions.
Artifact writes verify every declared hash alias against the persisted bytes
before mutation and store canonical `artifact_sha256`/`sha256`/`artifact_path`;
malformed or divergent declarations fail closed on direct storage and preserve
the public `Confirmed` → `Suspected` downgrade on ingestion without repair
(ADR-0016). Unchanged PoC refreshes preserve timestamps and avoid rewriting
evidence; changed content refreshes coherent UTC `timestamp`/`captured_at`.
`redaction.patterns` is the sorted union across raw output, command, and target,
and `redaction.applied = false` is preserved as fail-closed.

Schema v3 (ADR-0017) makes `engagement_mode` explicit on new findings and
artifacts. Missing/invalid modes and cross-context merge conflicts fail closed;
legacy v1/v2 findings remain readable without invented modes, and versions
above 3 are rejected. Reports continue to require a replayable artifact before
rendering `Confirmed`. Evidence writes, refreshes, and prunes are also appended
to `evidence_audit.jsonl`, a hash-chained, secret-free lifecycle journal
(`schema_version = 1`) that is never rendered as report content. A corrupt or
unwritable journal blocks the related evidence mutation; read-only
verification leaves no new ledger files.

On load, `findings_schema.migrate_finding()` normalizes findings: a `Confirmed`
finding without a valid replayable artifact is downgraded to `Suspected`, so
reports and the observation service never present it as confirmed. Phase 4
heuristic JSON files (`post-exploit.json`, `lateral-movement.json`,
`data-exfil.json`, `persistence.json`, `token-theft.json`, and
`credential-dumping.json`) are surfaced by `ObservationService` as `Suspected`
heuristic items and are never counted as confirmed findings.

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

Implementation (`build_exec_summary_html()` in `report_gen.py`) renders a
structured A4 sheet (`@page{size:A4 portrait}`, `@media print`, inline CSS only,
no JavaScript, external assets, or PDF dependency) from sanitized findings and an
optional mission context. The Markdown mirror is generated from the same model.

- `report_gen.py` loads `mission/state.json` when present so a standalone Phase 5
  run can include mission scope, authorization, mandate, outcomes, budget,
  confidence, degradation, and coverage context.
- `mission_report.py` builds that context from mission state and regenerates
  `exec-summary.md`/`exec-summary.html` when writing the Mission Control summary;
  the full mission section stays in `report.md`/`report.html` and is not appended
  to the compact executive summary.
- Action outcomes (`Executed`, `Compensated`, `Simulated`, `Suspended`, `Denied`,
  `Compensation-Failed`) are counted separately from finding statuses.
- Every dynamic value is escaped and redacted before rendering; a finding marked
  `Confirmed` without a replayable evidence artifact is rendered as `Suspected`
  and listed as a data gap. Missing impact data stays `Not-Quantified`.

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
- Schema v3 mode missing/conflicting or future version → fail closed; legacy
  v2 without mode remains `Confirmed`.
- Evidence audit journal corruption or failed append → mutation blocked;
  journal records contain no raw/secret fields.
