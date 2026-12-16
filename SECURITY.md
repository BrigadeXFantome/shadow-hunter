# Security policy

## Authorized use

Pentx is an offensive-security agent intended only for targets for which the
operator has explicit written authorization. Do not use it against systems you do
not own or have permission to test.

## Reporting a vulnerability

Report vulnerabilities in Pentx itself through a private GitHub Security
Advisory on this repository. Do not open a public issue for an unpatched
vulnerability.

Include:

- affected version/commit;
- a minimal reproduction;
- impact and prerequisites;
- any suggested fix;
- whether target data or secrets were exposed.

Do not include real credentials, personal data, or third-party target data in the
report. Use synthetic examples.

## Supported versions

The `main` branch and the latest `pentx-autonomy-s*` tag are supported. Older
tags may not receive security fixes.

## Safety invariants

The target design is fail-closed:

- No active action outside an authorized scope root.
- No Tier 3 action without two ephemeral signals or a signed window.
- No `Confirmed` finding without a replayable evidence artifact.
- No unauthenticated approval mutation.
- No secret in the graph, journal, logs, snapshots, or report.
- No execution after an integrity error.
- No silent scope expansion.
- No safety bypass in degraded/performance mode.

If the current runtime does not enforce one of these, treat it as a security bug
and report it.

## Local secrets

- Mandate key: `~/.pentx/mandate.key`, `0600`.
- API token: `~/.pentx/token`, `0600`.
- Never put tokens/keys in environment variables, URLs, logs, or commits.
- Rotate immediately if a token or key is exposed.

## Scope and authorization

- The signed mandate is the source of truth.
- CLI flags may narrow scope, not broaden it.
- Ephemeral labs require two independent signals.
- Break-glass is signed, time-bounded, logged, and never agent-triggered.

## Disclosure

We aim to acknowledge reports within 3 business days and provide a remediation
plan within 10 business days. Timelines may vary with severity and complexity.
