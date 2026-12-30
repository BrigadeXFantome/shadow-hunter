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

The boundaries above describe the current runtime. D5 (docs-only, in review on
`docs/lot-d5-architecture-adrs`) records additional proposed boundaries; none is
active until its ADR is accepted and a separate implementation lot lands.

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

## Deferred D5 threat surfaces and proposed controls (not implemented)

[ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md)
is Accepted for the decision matrix; ADR-0019 to ADR-0024 are **Proposed**.
D5 adds no runtime code, dependency or AGPL import; D2c and the current S5
runtime are unchanged. These controls are requirements for future separate lots,
not active mitigations today.

| Threat | Proposed required control | ADR / risk |
|---|---|---|
| Scope expansion outside mandate, denylist bypass, unpinned scope mutation | Evidence-bearing `scope.propose` only, auto-inclusion limited to initial signed mandate, async operator approval for expansion, denylist/forbidden zone rejected fail-closed, immutable versions/CAS, stale/ambiguous rejected; gate p95 < 20 ms | ADR-0019 / R-22 |
| Network action bypasses proxy or produces unverifiable evidence | Proxy mandatory for the E2b profile (no direct fallback), scope/rate enforcement, durable ordered metadata-only evidence replayable offline, fail closed on bypass/unavailability/invalid proof; plain Termux lacks E2b; p95 < 50 ms CI / < 150 ms Termux; ADR-0012 budgets unchanged; no TLS interception | ADR-0020 / R-23 |
| Sandbox escape, unrecorded action, secret/path exposure | Ephemeral per-action container, read-only root, bounded tmpfs/workspace and explicit CPU/memory/pids/time/FS/output/network limits, digest-pinned image, no host secret/path/runtime socket, stale or mismatched `BranchLease`/`ActorRef`/`request_id` rejected, cleanup/orphan recovery, no host fallback; ADR-0014 alone is not OS isolation | ADR-0021 / R-24, R-28 |
| Malicious dynamic tool/skill/MCP promotion | Sandbox-only `tool.propose`, freeze/hash, static and supply-chain checks (AGPL/deps banned), sandbox validation, hash-bound explicit operator approval, declarative `ModuleRegistry` binding to reviewed handlers/contract, no dynamic import/plugin, untrusted MCP no auto-launch, fail-closed revocation | ADR-0022 / R-25 |
| Planner state drift, replay divergence, duplicates, corruption | Durable versioned/hash-bound event-sourced state, deterministic replay without network/tools/mutations, intent durable before dispatch, single-writer lease/epoch fencing, duplicate reconciliation, fail-closed `Integrity-Error`, ADR-0015 retention; planner p95 < 100 ms, graph budgets unchanged | ADR-0023 / R-26 |
| Unbounded fan-out/workers, stale results, budget overspend, orphaned work | Depth ≤ 2, fan-out ≤ 4, nodes ≤ 21, active workers ≤ 4, lease TTL 30 s/300 s, item timeout 60 s/300 s, atomic budget subdivision ≤ parent, every action re-gated, stop/kill/reap cascade, no swarm; implementation deferred after E1 | ADR-0024 / R-26, R-18 |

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
| D5 decision matrix/entry gates (proposed controls not implemented) | ADR-0018 (Accepted) |
| Versioned scope/`scope.propose` (proposed) | ADR-0019 |
| Mandatory proxy/replayable evidence (proposed) | ADR-0020 |
| Sandboxed shell/Kali (proposed) | ADR-0021 |
| Two-stage dynamic tools/skills/MCP (proposed) | ADR-0022 |
| Persistent event-driven planner (proposed) | ADR-0023 |
| Bounded hierarchical orchestration (proposed, deferred after E1) | ADR-0024 |

## Residual risks

- A target can still detect a careful scan; the budget reduces but does not
  eliminate detection.
- HMAC protects against tampering, not against a compromised operator host.
- Evidence can be incomplete if a tool fails; the report must show that state.
- Synthetic benchmarks cannot cover every real graph shape.
- R-22 to R-26 and R-28 lack their proposed D5 mitigations in the current
  runtime: there is no versioned scope service, mandatory proxy, container
  sandbox, dynamic-tool promotion or persistent planner yet. E2b/E3a may be
  unavailable on hosts lacking the required isolation (e.g. plain Termux) and
  must fail closed rather than fall back. ADR-0014 compensation is not an OS
  sandbox. R-27 is closed by PR #63 and remains out of D5 scope.
