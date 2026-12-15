# Threat model

## Assets

- Operator authorization: mandate, key, approvals, signed windows.
- Target integrity and availability.
- Evidence integrity and confidentiality.
- Local secrets: API tokens, credentials, cookies, keys.
- Mission audit trail: WAL, ledger, graph events, snapshots.
- Business impact data and operator context.

## Adversaries

| Adversary | Capability | Goal |
|---|---|---|
| Unauthorized user | Can run the CLI, supply targets | Test without authorization |
| Malicious target | Controls HTTP/DNS responses, timing, WAF | Cause scope confusion, detection, or data exfiltration |
| Local attacker | Reads files/logs, races processes | Steal tokens/keys, tamper evidence |
| Compromised tool | Returns crafted output | Inject report content, fake findings |
| Careless operator | Broad mandate, auto-approves batches | Cause destructive blast radius |
| Agent bug | Logic error in gate/planner | Execute out of scope or without evidence |

## Trust boundaries

1. Operator ↔ agent: authenticated approval API, signed mandate, dashboard.
2. Agent ↔ target: all input untrusted; scope and tool output validated.
3. Agent ↔ local storage: `0600`, hash chains, atomic writes.
4. Agent ↔ subprocess tools: argument lists, no shell, timeouts, output limits.
5. Agent ↔ optional external services: disabled by default; explicit opt-in.

## STRIDE analysis

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Forged mandate or approval token | HMAC mandate, token auth, constant-time compare |
| Tampering | Edited WAL/ledger/evidence | Hash chains, checksums, content addressing |
| Repudiation | No proof an action ran | WAL before/after, signed operator decisions |
| Information disclosure | Secrets in logs/reports/graph | Redaction, no secrets in graph, restricted evidence |
| Denial of service | Scanner floods target or host | Risk budget, concurrency limits, circuit breaker |
| Elevation of privilege | Tier 1 action becomes Tier 3 | Action profiles, tier checks at gate, no dynamic upgrade |
| Scope confusion | CNAME/CDN/IDN bypass | Resolver with pinning, IDNA, IPv6, exclusions |
| Replay | Reuse approval or signed window | Single-use, nonce, TTL, mandate binding |
| Prompt/tool injection | Malicious tool output in report | HTML escaping, evidence validation, no code execution |
| Supply chain | Malicious dependency | Stdlib-first, ADR for dependencies, pip-audit |
| Local race | Concurrent budget overspend | Atomic reservations, file locks |

## Abuse cases and required behavior

1. **Operator asks to scan a CDN IP range.** Resolver denies unless the CIDR is an
   explicit active root; vhost-only authorization is used.
2. **Target returns a 302 to an out-of-scope host.** The redirect is not followed
   automatically; the new host is re-evaluated.
3. **A tool reports a critical SQL injection without evidence.** The finding is
   `Suspected`; the report does not say `Confirmed`.
4. **An attacker tampers with the WAL.** Replay detects a hash mismatch and
   stops execution.
5. **An operator accidentally approves a destructive batch.** Blast radius,
   target list, and compensation are shown; the window is time-bounded.
6. **A malicious response contains `<script>`.** Report rendering escapes it.
7. **A second process tries to use the API.** Token auth and loopback binding
   deny it.
8. **A key is lost.** Missions fail closed; no silent regeneration.

## Security invariants mapped to ADRs

| Invariant | ADR |
|---|---|
| Signed mandate, single-use approvals | ADR-0001 |
| Scope fail-closed, DNS pinning | ADR-0002 |
| Budget/circuit breaker | ADR-0003 |
| Tier 3 two signals/window | ADR-0004 |
| Graph replay, no secrets | ADR-0005 |
| Planner respects confidence/budget | ADR-0006 |
| Confidence thresholds | ADR-0007 |
| No fabricated business impact | ADR-0008 |
| Co-Pilot default, authenticated API | ADR-0009 |
| Evidence integrity, redaction | ADR-0010 |
| WAL integrity, recovery | ADR-0011 |
| Performance fallback safe | ADR-0012 |

## Residual risks

- A target can still detect a careful scan; the budget reduces but does not
  eliminate detection.
- HMAC protects against tampering, not against a compromised operator host.
- Evidence can be incomplete if a tool fails; the report must show that state.
- Synthetic benchmarks cannot cover every real graph shape.
