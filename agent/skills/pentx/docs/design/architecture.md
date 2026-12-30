# Architecture

## Context

Pentx is a local, Termux-first offensive-security agent. It receives a target,
a goal, and a signed mandate. It discovers an attack surface, maintains an asset
graph, selects actions under a risk budget, executes them through controlled
adapters, and reports evidence-backed findings.

The architecture must be safe by construction: authorization, scope, budget, and
evidence are enforced on the path to execution, not in a reporting layer.

## Current baseline (2026-12-27)

C1–C3 were delivered on `feat/s5-business-ux` (PR #59–#61) and included in S5,
promoted to `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`): shared
immutable runtime contracts (ADR-0013), the closed `CommandService` with durable
leases/idempotency/hash-chained audit, the immutable `ModuleRegistry`, and
immutable module-to-command bindings. C4 (`pentx command`) is merged into
`main` via PR #63 (`44c34cb`); it adds the operator CLI over the closed command
service and durable branch leases without dynamic loading, plugin execution, or
extra authority. D4 is merged via PR #64 (`1819bca`) and D6 is merged via PR #65
(`c8c7869`) with the documentation drift guardrail. D1 (ADR-0014) is complete:
D1a is merged via PR #66 (`517f34b`) and provides the bounded compensation
runner; D1b is merged via PR #67 (`9f55d68`) and wires it into
`CompensationController` with spawned subprocess execution by default,
allowlisted adapters, and no silent in-process fallback; D1 closeout is PR #68
(`006f83b`). D2a (ADR-0015, docs-only) is merged via PR #69 (`7746dad`) and
defines storage classes, the centralized `StorageRetentionConfig` contract,
snapshot schema v2, and graph compaction without archive deletion. D2b-1 is
merged into `main` via PR #70 (`3e5eba3`): runtime configuration with sources,
hash-chained `mission/retention.jsonl` ledger, snapshot v2 with explicit
migration/`.v1.bak`, and checkpointed graph compaction with immutable archives.
D2b-2 (ops rotation, evidence pruning, `pentx storage` CLI) is merged into
`main` via PR #71 (`4136d0a`, squash of `0e72d13` + `1b400a3`), completing D2
(D2c deferred): `mission/trace.jsonl` and `output/gate-audit.jsonl` rotate into
immutable checksummed `<stem>.segment-<seq:06d>.jsonl` archives; aggregate
readers keep reports and observation compatible; explicit audited prune removes
verified orphan evidence and expired unconsumed proposals; `pentx storage
status|compact|prune` exposes the configuration and maintenance operations.
The mission runtime remains single-agent and single-mission-branch;
compensation operations run in a bounded spawned worker by default while the
main runtime stays local.

**Lot 3 evidence contracts (2026-12-30, ADR-0017):** findings use schema v3
with explicit `client`/`lab`/`ctf` engagement modes propagated from execution
context through findings, evidence artifacts, and merges. Legacy v1/v2 records
remain readable without invented modes, conflicts and future schema versions
fail closed, and `FindingsStore` records evidence lifecycle events in the
locked, private, append-only hash-chained `evidence_audit.jsonl`
(`schema_version = 1`). The journal is separate from `mission/retention.jsonl`
and from finding payloads; audit corruption or a failed append blocks the
corresponding write or prune.

## Components

```mermaid
flowchart TD
  CLI[CLI / Dashboard] --> MC[Mission Controller]
  MC --> MV[Mandate Verifier]
  MC --> SR[Scope Resolver]
  MC --> RB[Risk Budget]
  MC --> GATE[Gate]
  GATE --> EX[Action Executor]
  EX --> J[Action Journal WAL]
  EX --> EV[Evidence Store]
  EX --> GR[Asset Graph]
  GR --> CE[Dynamic Cost Engine]
  CE --> PL[Planner]
  PL --> MC
  GR --> RP[Report Generator]
  EV --> RP
  MV --> GATE
  SR --> GATE
  RB --> GATE
```

| Component | Responsibility | Critical invariants |
|---|---|---|
| Mission Controller | Branch lifecycle, goal selectors, suspension | Only the affected branch suspends |
| Command Service | Closed command registry, durable leases, idempotent audited execution | Validate before execute; no secret/raw error leakage; fail closed on integrity errors |
| Module Registry | Declarative module/agent catalog validation | Strict local JSON; no imports, entrypoints, paths, or authority |
| Module Bindings | Immutable module-to-`CommandSpec` assignment | Exhaustive, unique, code-backed bindings; no dynamic loading or authority |
| Mandate Verifier | Canonical JSON, HMAC, expiry, nonce, policy hash | Fail-closed on any mismatch |
| Scope Resolver | Root matching, IDN/IPv6, DNS pinning, attestation | No active action outside an active root |
| Risk Budget | Reservations, settlement, detection score, breaker | No overspend; no bypass in degraded mode |
| Gate | Combines mandate, scope, budget, tier, confidence | Deny by default; no cached stale allow |
| Action Executor | Tool adapters, timeouts, compensation | No `shell=True`; bounded blast radius |
| Compensation Runner | Isolated capture/restore/verify worker and allowlist (ADR-0014) | Subprocess by default; bounded JSON; no shell; fail closed; no silent fallback |
| Action Journal | Hash-chained WAL, replay | Integrity error stops execution |
| Storage Retention | Centralized config resolution, rotation/compaction, audited retention (ADR-0015) | No hard-coded thresholds; fail closed on invalid config; no automatic audit/graph/evidence purge |
| Asset Graph | Nodes/edges, confidence, event sourcing | No secrets; deterministic replay |
| Dynamic Cost Engine | Lazy, versioned action cost | Invalidate on policy/graph change |
| Planner | Goal selectors, search, alternatives | Deterministic; respects budget/confidence |
| Evidence Store | Schema-v3 findings, content-addressed artifacts, mode propagation, evidence audit journal | No mode invention/conflict merge; `Confirmed` requires valid artifact; missing/raw secrets absent; audit integrity failure blocks mutations |
| Report Generator | HTML/MD/JSON/exec summary | Redaction and HTML escaping |

## Execution path

1. Load mission state and mandate.
2. Resolve the target and pin addresses.
3. Ask the planner for a candidate action and reservation.
4. Verify mandate, scope, budget, tier, confidence, and gate cache.
5. Append a decision event to the WAL.
6. Execute through a command service (lease, explicit actor, idempotency, audit) and a tool adapter (or simulate).
7. Append a settlement event and graph events.
8. Update evidence, confidence, and budget.
9. Recompute invalidation and continue or suspend.

The gate is a hard boundary. The planner cannot call the executor directly.

## Trust boundaries

- **Operator ↔ agent**: signed mandate, authenticated approval API, dashboard.
- **Agent ↔ target**: untrusted input, network responses, tool output.
- **Agent ↔ local storage**: WAL, ledger, graph, evidence, token, key,
  `evidence_audit.jsonl` integrity chain, and operator-owned storage retention
  configuration/audit ledger (ADR-0015, ADR-0017).
- **Agent ↔ external tools**: subprocess boundaries, argument validation.
- **Agent ↔ compensation adapters**: allowlisted adapters in a spawned worker
  by default, bounded JSON protocol, timeout/cancel/reap, and explicit opt-in
  for any in-process compatibility path (ADR-0014).
- **Agent ↔ optional external models**: disabled by default; explicit opt-in.

## Failure modes

| Failure | Required behavior |
|---|---|
| Missing/invalid mandate | Deny, show `mandate_invalid` |
| Unresolvable/ambiguous scope | Deny or suspend |
| Corrupt WAL/ledger | `Integrity-Error`, stop execution |
| Budget exhausted | Suspend branch; Auto-Pilot stops at 100% |
| Missing evidence | `Suspected`, never `Confirmed` |
| Missing/invalid/conflicting engagement mode or future finding schema | Typed error; fail closed before persistence/merge; legacy v2 without mode still reads |
| Corrupt evidence audit chain or failed audit append | Abort evidence write/refresh/prune before mutation; no journal on read-only checks |
| Tool timeout | Settle as failed/suspended; no blind retry |
| Performance limit | `degraded` mode; no safety bypass |
| Compensation failure | Notify operator; keep mission state; block/suspend branch |
| Compensation runner unavailable or rejects adapter | Fail closed before action/capture; no in-process fallback |
| Invalid storage retention config | Typed error; abort before mutation; `pentx storage status` exits non-zero |
| Retention audit write or compacted checkpoint fails | Fail closed; no rotation/compaction/migration/deletion |

## Deployment and performance

- Single local process; no required network service.
- SQLite snapshots and JSONL logs under the session directory. D2b-1
  implements the `StorageRetentionConfig` runtime contract, snapshot v2
  migration, and graph compaction at 64 MiB or explicitly without deleting
  archives. D2b-2 adds ops-log rotation at 8 MiB with 4 archives, explicit
  evidence pruning, and the `pentx storage` CLI. Defaults never purge audit,
  graph archives, or evidence automatically; all thresholds come from
  `StorageRetentionConfig`.
- `pentx storage status` is read-only and shows effective thresholds plus
  `default`/`config`/`env`/`cli` sources; `compact` and `prune` require
  `--confirm` and audit mutations in `mission/retention.jsonl`. Evidence
  write/refresh/prune lifecycle events are additionally recorded in the
  hash-chained `evidence_audit.jsonl` (ADR-0017), and journal integrity
  failures block the corresponding evidence mutation.
- Optional local Web dashboard binds loopback with token auth.
- Performance targets are defined in ADR-0012 and measured by
  `benchmark_graph.py` and `benchmark_planner.py`.

## Dependency rules

- `lib/mandate.py`, `lib/scope_resolver.py`, `lib/risk_budget.py`, and
  `lib/destruction_policy.py` must not import the planner or reporting layers.
- `lib/asset_graph.py` must not import tool adapters.
- `lib/runtime_contracts.py` is pure validation/serialization vocabulary; it
  must not import services, planners, or executors, or perform direct
  filesystem, network, subprocess, or code-loading I/O.
- `lib/dynamic_cost.py` may read graph snapshots but must not mutate them.
- Reporting reads evidence and graph state; it must not execute actions.
- `lib/command_service.py` must not import planners, executors, or reporting layers; `lib/command_pilot.py` may bind only to mission mutations that preserve gate, mandate, approval-ledger, and compensation checks.
- `lib/module_registry.py` only validates declarative manifests and reads the strict local module catalog; it must not import or execute declared modules, agents, entrypoints, or paths, and must not grant authority.
- `lib/module_bindings.py` only validates immutable module-to-`CommandSpec` bindings against already registered code specs and declared module commands; it must not import or execute modules, paths, plugins, or entrypoints, mutate command registries, or grant authority.
- `lib/compensation_runner.py` owns bounded worker spawning, allowlist validation, protocol framing, timeout/cancel/reap, and secret scanning; it must never use `shell=True` or fall back to in-process execution. `lib/compensation.py` must route capture/restore/verify and simulation through the configured runner by default and must not spawn processes directly.
- `lib/storage_retention.py` owns centralized retention defaults, strict config resolution/validation/source tracking, policy types, ops rotation/readers, and the `mission/retention.jsonl` audit ledger; storage, compaction, rotation, evidence, and CLI code must consume its resolved configuration and must not embed retention threshold literals. `graph_compaction.py` coordinates immutable graph archives/checkpoints and crash-safe resume; `storage_cli.py` owns `storage status|compact|prune`.
- `lib/findings_schema.py` owns finding schema versions, legacy compatibility, `engagement_mode` normalization/validation/propagation, merge conflict rules, and evidence artifact validation. `lib/audit_journal.py` owns canonical hashing, locking, private durable appends, verification, and secret-field rejection for `evidence_audit.jsonl`; `lib/evidence_audit.py` is its compatibility surface. `lib/pentx_common.py` composes both and must not bypass either contract.
- New runtime dependencies require an ADR.

## Deferred post-D4 architecture (D5 in review / E1–E4 proposals — not implemented)

D5 is a docs-only lot in review on `docs/lot-d5-architecture-adrs`, based on
`main` `8bc510e` (Option A, PR #93): [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md)
is **Accepted** for the decision framework and matrix, while
[ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md) to
[ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md) are **Proposed**.
No runtime code, dependency, AGPL import or E1–E4 behavior is added; D2c remains
deferred. Each future implementation requires acceptance of its target ADR, a
separate lot, explicit gates, and fail-closed tests. Current runtime remains
single-agent, single-branch, with a closed static module catalog.

- **E2a — versioned evolving scope (`scope.propose`, ADR-0019, proposed,
  priority GO)**: the agent may only propose a target with evidence and
  justification; auto-inclusion is strictly limited to the initial signed
  mandate; any expansion requires asynchronous operator approval; denylist or
  forbidden-zone hits fail closed; immutable versions/CAS and audit. Off the hot
  path, gate p95 < 20 ms (R-22).
- **E2b — mandatory traffic proxy and replayable evidence (ADR-0020, proposed,
  conditional GO after E2a)**: active traffic routing through a central proxy
  enforcing the active scope and rate limiting, with durable/ordered/offline-
  replayable evidence; bypass, unavailability, missing policy or invalid proof
  fails closed without direct fallback; dedicated proxy budget p95 < 50 ms CI /
  < 150 ms Termux, ADR-0012 budgets unchanged, no TLS interception (R-23).
- **E3a — sandboxed shell/Kali execution (ADR-0021, proposed, conditional GO
  under container runtime and security review)**: ephemeral per-action
  container by default, read-only root, bounded workspace/tmpfs and explicit
  resource limits, pinned image digest, no host secret/path/runtime socket,
  correlation with `BranchLease`/`ActorRef`/`request_id`, orphan cleanup, no
  host fallback. ADR-0014 compensation remains distinct and is not an OS
  sandbox; Termux without isolation marks E3a unavailable (R-24/R-28).
- **E3b — two-stage dynamic tools/skills/MCP (ADR-0022, proposed, conditional
  GO after E3a/E2b)**: sandbox-only `tool.propose`, then freeze/hash, static and
  supply-chain analysis, sandbox validation, explicit operator approval bound
  to hashes, and declarative promotion into `ModuleRegistry` bound to reviewed
  handlers or the sandbox contract; no dynamic import/plugin, untrusted MCP
  without auto-launch, fail-closed revocation (R-25).
- **E1 — persistent event-driven planner (ADR-0023, proposed, study/ADR GO,
  implementation in a separate lot after D5)**: durable versioned/hashed state
  and events, mandate/scope/policy/budget/graph bindings, deterministic replay
  without network/tools/mutations, intent durable before gate dispatch,
  single-writer/lease fencing, duplicate reconciliation, integrity failure
  fails closed, ADR-0015 retention, planner p95 < 100 ms and graph budgets
  unchanged (R-26).
- **E4 — bounded hierarchical orchestration (ADR-0024, proposed, deferred
  after E1)**: explicit depth ≤ 2, fan-out ≤ 4, total nodes ≤ 21, active workers
  ≤ 4, lease TTL default/max 30 s/300 s, work-item timeout default/max 60 s/300 s,
  atomic budget subdivision, every action re-gated/audited, stale results
  rejected, cascade stop/kill/reap. No swarm (R-26/R-18).

## Open questions

- Dashboard transport (local HTTP vs terminal UI).
