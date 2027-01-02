# ADR-0020 — Mandatory traffic proxy and replayable network evidence

- **Status:** Accepted
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Scope checks and risk budgets are enforced before an action is dispatched, but
an executor or tool can still open a direct network connection, follow an
off-scope redirect, bypass rate limits, or emit traffic that cannot be verified
after the fact. ADR-0018 selects E2b conditionally after E2a (ADR-0019), with
R-23 as its risk: bypass of mandatory traffic controls or non-replayable network
evidence.

E2b is not a current runtime component. It must fail closed where the host
cannot enforce a no-bypass boundary, and it must not relax the existing
ADR-0012 performance budgets.

## Decision drivers

- Enforce active scope and rate limits at the network boundary, independently
  of planner intent or tool behavior.
- Prevent silent direct egress and off-scope redirects/rebinding.
- Produce complete, bounded, tamper-evident, replayable network evidence without
  storing secrets or raw payloads by default.
- Preserve ADR-0012 budgets and keep proxy overhead separately measured.
- Reuse ADR-0002 scope resolution, ADR-0003 budgets, ADR-0010 evidence,
  ADR-0013 correlation, and ADR-0015/0017 storage and audit contracts.
- Fail closed on missing policy, unavailable proxy, bypass, or unverifiable
  evidence; keep observation read-only.
- Avoid scope creep: no generic audit-chain rotation (D2c deferred) and no TLS
  interception unless separately approved.

## Considered options

1. **Optional proxy with best-effort logging.** Rejected: tools can bypass it
   and evidence is incomplete.
2. **Per-tool wrappers only.** Rejected: each tool would duplicate enforcement
   and any unwrapped path would remain a bypass.
3. **Mandatory central proxy with OS/sandbox-enforced routing and fail-closed
   replayable evidence.** Chosen, conditional on observable host enforcement.
4. **Transparent TLS interception at the proxy.** Rejected for E2b: expands the
   trust boundary, requires certificate manipulation, and is unnecessary for
   scope/rate/evidence metadata; requires a separate future ADR.

## Decision outcome

E2b implementations MUST provide a central traffic checkpoint and enforce it as
follows:

- **Coverage.** When an E2b-enabled mission executes a network-capable action,
  every target-directed connection from its executors, tools, shell, or sandbox
  MUST traverse the proxy. Executors MUST NOT have a direct route to targets.
  Hosts that cannot enforce this boundary (for example a plain Termux host
  without namespaces/container networking) MUST report E2b unavailable and deny
  E2b-profile active network execution; they MUST NOT claim proxy enforcement.
  Loopback control channels that are not target traffic require explicit,
  separately reviewed policy.
- **Policy enforcement.** The proxy MUST evaluate the immutable active scope
  version (ADR-0019), ADR-0002 canonicalization/DNS pinning, method/protocol/
  port, action and mission identity, approved `ExecutionContext`, and rate/
  concurrency budget atomically before forwarding. Unknown, stale, missing,
  mismatched, or ambiguous scope/policy denies the request. Off-scope redirects
  and DNS rebinding MUST NOT be followed or resolved to an unpinned address.
- **No silent bypass.** Direct egress, proxy bypass, tampering with proxy routing
  or policy, or use of an unsupported protocol MUST be blocked and recorded as a
  security event. Repeated or integrity-affecting attempts are an
  `Integrity-Error`: affected active actions stop and the branch is suspended;
  observation and read-only inspection remain available. No degraded mode may
  fall back to direct connections.
- **Protocol scope.** Supported target traffic (initially explicit allowlisted
  TCP/HTTP(S) forwarding and, where reviewed, SOCKS-style TCP forwarding) goes
  through the proxy. Raw sockets, ICMP, protocols that cannot be policy-filtered,
  and TLS payload inspection are outside E2b unless extended by a future ADR.
  Unsupported traffic is denied.
- **Identity and correlation.** Every proxy decision carries `mission_id`,
  `branch_id`, `ActorRef` identity, `request_id` / `action_id`, immutable scope
  version and policy hashes, and proxy version. Missing or mismatched
  correlation denies the request.

### Replayable network evidence

- Every connection attempt MUST produce an immutable, ordered evidence record
  containing at least: record identifier and sequence, timestamps, correlation
  IDs, scope version/hash, policy hash, canonical target host/port/protocol and
  pinned address, decision (`allow`/`deny`) and reason, rate-limit/budget
  outcome, bytes sent/received, duration, outcome (`completed`, `denied`,
  `failed`, `interrupted`), proxy version, and content/integrity hash.
- Evidence MUST be replayable offline: a verifier recomputes canonical
  encoding, verifies sequence/hash continuity and linkage to the active scope/
  policy versions, and checks that every observed allow/deny matches the
  recorded decision inputs. Replay MUST NOT open network connections, execute
  tools, or mutate mission state.
- The durable decision record MUST be committed before a request is forwarded.
  Outcome records MUST be committed when the connection ends; crash recovery
  marks incomplete attempts `interrupted` without inventing a successful
  outcome. If evidence storage is unavailable, full, corrupted, or fails
  verification/appending, new active requests are denied and active streams are
  closed; evidence MUST NOT be silently dropped.
- Payloads, request/response bodies, headers, cookies, credentials, and tokens
  MUST NOT be stored by default. Only metadata plus bounded, redacted details
  explicitly enabled by policy may be recorded, satisfying ADR-0017's secret and
  raw-field rejection rules. Evidence queues, buffers, logs, bodies, and replay
  work MUST be bounded; overflow applies backpressure/denial, never truncation
  of required decision/outcome metadata.
- Evidence MUST integrate with existing content-addressed evidence and
  `ObservationService` contracts. D2c is not authorized: E2b MUST NOT create a
  parallel generic audit chain with independent rotation. Any extension to an
  existing audit journal must preserve its schema, chain, durability, and
  retention semantics.

### Performance budget

ADR-0012's budgets remain unchanged: graph load+plan p95 < 750 ms CI /
1,000 ms Termux, planner decision p95 < 100 ms, and no-network gate p95 < 20 ms.
E2b adds a separate dedicated budget:

| Measurement | Environment | Dedicated target |
|---|---|---|
| Proxy overhead per small request (proxy end-to-end minus direct loopback baseline) | CI loopback | p95 < 50 ms |
| Proxy overhead per small request (same fixture) | Termux/ARM | p95 < 150 ms, recorded in release validation |

- The implementation MUST publish before/after loopback measurements using at
  least 20 measured samples after 2 warm-ups on a fixed local fixture, without
  any external network. Policy evaluation, rate limiting, evidence commit, and
  proxy forwarding for that fixture are included in the measured overhead.
- These are proxy-specific targets, not substitutes for ADR-0012 budgets, and
  MUST NOT be used to relax any existing threshold. Streaming throughput and
  evidence volume are measured separately and bounded by policy.
- If a dedicated target is exceeded, the visible `degraded` behavior applies
  only to non-safety work; gate/scope/evidence/rate-limit checks are never
  bypassed. If safety controls cannot run within bounds, requests are denied.

## Consequences

### Positive

- Scope and rate limits cannot be bypassed by an unwrapped tool or direct
  socket when E2b enforcement is available.
- Network decisions become independently verifiable and replayable without
  storing sensitive payloads.
- Proxy cost has explicit, separate performance budgets and benchmark protocol.

### Negative

- E2b requires host network isolation and therefore cannot promise enforcement
  on plain Termux or any environment lacking that boundary.
- The proxy and durable pre-forward evidence commit add latency and operational
  complexity.
- Operators must approve protocol allowlists and review tamper/denial alerts.

### Risks

- **R-23 — bypass or non-replayable evidence.** Mitigation: mandatory routing,
  fail-closed on bypass/proxy/policy/evidence failure, tamper-evident records,
  crash/replay tests.
- **DNS rebinding, redirects, or IP literals escape scope.** Mitigation:
  canonicalization, pinned-address verification in proxy, redirect re-check,
  deny off-scope hops.
- **Evidence leaks secrets or grows without bound.** Mitigation: metadata-only
  defaults, redaction/secret rejection, bounded queues and artifacts, ADR-0015
  retention.
- **Performance regressions.** Mitigation: dedicated loopback benchmark and
  unchanged ADR-0012 tests.
- **False sense of protection on unsupported hosts.** Mitigation: E2b must
  report unavailable and deny E2b active execution when no-bypass enforcement
  is impossible.

## Security and operational impact

- **Threat model impact:** the proxy becomes a high-value trust boundary and
  target of tampering, policy confusion, DNS/redirect bypass, DoS, and evidence
  poisoning. It holds no target payloads by default and does not decrypt TLS.
- **Failure mode and fail-closed behavior:** proxy unavailable, missing/stale/
  ambiguous policy, failed evidence append/verification, bypass detection, or
  corrupted evidence state blocks active network traffic and raises an
  operator-visible error. Observation stays read-only; no direct-egress fallback.
- **Operator-visible changes:** proxy status and policy/scope versions,
  allow/deny/tamper/evidence-health alerts, bounded network evidence in
  `ObservationService`, and benchmark reports.
- **Migration and rollback:** no runtime change under this docs-only ADR.
  Implementing E2b is opt-in per mission/execution profile and must be
  revertible by disabling the profile, which restores the prior fail-closed
  network behavior without changing stored evidence or scope history.

## Compliance tests

- Direct egress and proxy bypass attempts are blocked before target contact;
  missing policy/scope, stale version, unsupported protocol, and mismatched
  actor/branch/request correlation deny fail-closed.
- Off-scope redirects, DNS rebinding, unpinned IPs, and encoded target variants
  are denied; allowed requests traverse the proxy and respect rate/concurrency
  budgets.
- Proxy unavailable, policy corruption, evidence append/verification failure,
  and bounded-queue saturation deny new traffic and terminate active streams;
  repeated bypass triggers `Integrity-Error` and branch suspension.
- Crash/recovery tests preserve ordered decision/outcome evidence, mark
  incomplete streams `interrupted`, detect tamper/reorder/truncation, and never
  invent successful outcomes.
- Offline replay performs no network/tool execution or state mutation and
  verifies scope/policy linkage, decisions, and hashes; tampered evidence is
  rejected and visible.
- Evidence contains no payloads, headers, cookies, credentials, tokens, or
  secrets; optional redacted details obey bounds and ADR-0017 rules.
- `benchmark_proxy` (or equivalent) measures loopback proxy overhead against a
  direct baseline with the protocol above; CI enforces p95 < 50 ms and fails on
  regression; Termux p95 < 150 ms is recorded in the release checklist.
- ADR-0012 benchmarks and tests remain green without changed thresholds; no
  degraded-mode bypass of gate/scope/evidence/rate-limit controls exists.
- Enforcement is tested only on a host that actually blocks direct target
  egress; on Termux/unsupported hosts the test proves fail-closed unavailability.

## Links

- Related ADRs: [ADR-0002](0002-scope-resolver-dns-pinning.md),
  [ADR-0003](0003-risk-budget-and-adaptive-noise.md),
  [ADR-0004](0004-destruction-tiers-and-branch-suspension.md),
  [ADR-0010](0010-evidence-integrity-and-reporting.md),
  [ADR-0012](0012-performance-and-benchmark-policy.md),
  [ADR-0013](0013-runtime-contracts.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0017](0017-findings-schema-v3-engagement-mode-and-evidence-audit.md),
  [ADR-0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md),
  [ADR-0019](0019-versioned-evolving-scope-and-scope-propose.md),
  [ADR-0021](0021-sandboxed-shell-kali-execution-contract.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md),
  [threat model](../design/threat-model.md),
  [testing](../dev/testing.md)
- Plan: [risks](../plan/risks.md) (R-23),
  [acceptance criteria](../plan/acceptance-criteria.md),
  [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0020](../plan/adr-0020-summary.md)
