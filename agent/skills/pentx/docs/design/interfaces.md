# Interfaces and contracts

These are target contracts. Implementations may use Python function/class
interfaces, but the semantics are normative.

Current status (2026-12-30): C1–C3 were delivered on `feat/s5-business-ux`
(PR #59–#61) and are included in S5, promoted to `main` via PR #62 (`66a2416`,
tag `pentx-autonomy-s5`). C4 (`pentx command`) is merged into `main` via PR #63
(`44c34cb`); it adds the operator CLI over the closed command service and
durable branch leases without dynamic loading or extra authority. D4 is merged
via PR #64 (`1819bca`) and D6 is merged via PR #65 (`c8c7869`) with the
documentation drift guardrail. D1 (ADR-0014) is complete: D1a is merged via
PR #66 (`517f34b`) and D1b controller wiring is merged via PR #67 (`9f55d68`).
D2 (ADR-0015) is complete: D2a (PR #69), D2b-1 (PR #70, `3e5eba3`), and D2b-2
(PR #71, `4136d0a`) are merged into `main`; D2c is deferred. Lots 1–3 are
merged via PR #90 (`1ccf40d`), PR #91 (`3775e23`) and PR #92 (`c349a54`);
Option A is merged via PR #93 (`8bc510e`), which is the current `main`.
D5 is a docs-only lot in review on `docs/lot-d5-architecture-adrs` (not merged):
ADR-0018 is Accepted, ADR-0019 to ADR-0024 are Proposed, and no runtime code is
added. The contracts under "Deferred post-D4 contracts" are proposals only and
are not implemented; D2c remains deferred.

Lot 3 evidence contracts (2026-12-30, ADR-0017): `findings_schema.py` exposes
schema v3 with explicit `client`/`lab`/`ctf` `engagement_mode` propagation and
conflict rejection, while legacy v1/v2 data remains readable and future
versions fail closed. `audit_journal.py` (with compatibility module
`evidence_audit.py`) defines the locked, private, append-only hash-chained
`evidence_audit.jsonl` (`schema_version = 1`) used by `FindingsStore` for
`artifact_stored`, `artifact_refreshed`, `artifact_prune_intent`,
`artifact_pruned`, `proposal_prune_intent`, and `proposal_pruned` events.

## Runtime contracts (C1)

Shared immutable values live in `scripts/lib/runtime_contracts.py` (ADR-0013).
They are validation-only vocabulary: they do not replace the gate, mandate,
scope, budget, approvals, or evidence controls.

| Contract | Required content | Normative rule |
|---|---|---|
| `ActorRef` | `actor_id`, `kind` (`operator`, `agent`, `service`, `system`) | Only explicit `kind="operator"` passes `require_operator()`; identifiers never grant authority. |
| `ExecutionContext` | `request_id`, `mission_id`, `branch_id`, `actor`, optional `session_ref`, `mandate_id` | Carried explicitly per command; no ambient identity. `session_ref` avoids the reserved `session_id` secret-scanner key. |
| `BranchLease` | `lease_id`, `mission_id`, `branch_id`, `holder`, `epoch`, `acquired_at`, `expires_at`, optional `released_at` | Half-open active window `[acquired_at, expires_at)`. `assert_active(...)` rejects released, future, expired, mismatched, or stale-epoch writers. One active writer lease per mission branch; observation never acquires a lease. |
| `AgentSpec` | `agent_id`, `name`, `version`, `capabilities`, `module_ids`, `description` | Declarative metadata only; grants no scope, capability, or destructive authority. |
| `ModuleManifest` | `module_id`, `version`, `commands`, `capabilities`, `dependencies`, `description` | No entrypoints, paths, or code; no self-dependency; capabilities still require registry and gate checks. |
| `KnowledgeRef` | `ref_id`, `kind`, content `sha256`, `mission_id`, optional `source`, `label` | Pointer only, no content/path/secret; `assert_for_mission(mission_id)` rejects cross-mission references. |

Envelopes carry exactly `contract`, `schema_version` (`1.0`), and declared
fields. Missing/unknown/mistyped fields, invalid identifiers, naive
timestamps, and secret-like values fail closed with `RuntimeContractError`
(`runtime_contract_invalid`). Canonical JSON and `sha256:` digests are
deterministic; the contract module performs no direct I/O. Durable lease state
and atomic epoch changes are implemented by `CommandService` under ADR-0011
(C1).

## Command service and observation projection

`CommandService(mission_dir, mission_id=..., registry=..., clock=None)` executes
only commands declared in a closed, immutable `CommandRegistry`. Unknown names,
duplicate registrations, non-callable handlers, sensitive field/command names,
and malformed payloads fail closed. Execution order is fixed: validate command,
context, payload and request fingerprint; validate a durable active branch lease;
authorize the explicit actor `kind`; inspect/replay idempotency; append a
`command_started` audit event; run the handler; append `command_completed` or
`command_failed`.

- The command audit log is `commands.jsonl`; lease history is `leases.jsonl`.
  Both are hash-chained, append-only, fsynced, mode `0600`, and reject
  truncated/corrupt/symlinked files.
- Branch leases are durable single-writer leases with contiguous epochs starting
  at 1, half-open expiry, holder-only release, and fencing token
  `mission_id:branch_id:epoch`. Expired, released, stale, forged, or wrong-actor
  leases cannot execute commands.
- Idempotency is keyed by `request_id` and a SHA-256 fingerprint of command,
  normalized payload, and explicit `ExecutionContext`. Replaying an identical
  successful request returns `CommandResult(replayed=True)` without re-running
  the handler. Reusing a request with a different fingerprint or after failure /
  in-progress state is rejected.
- Handler errors are audited with a safe error code only; raw exception messages,
  payloads and secrets are never written. Invalid handler results fail closed as
  `invalid_result`.
- `inspect_command_runtime_readonly(mission_dir, mission_id=..., now=...)` returns
  `commands` and `leases` projections plus integrity errors without creating
  locks, directories, files, or temporary state.

`ObservationService` embeds those projections as top-level `commands` and
`leases` fields and reports projection integrity errors through `integrity.issues`.
The `branch.resume` pilot command calls the existing
`MissionController.resume_branch` path unchanged, so mandate, scope, risk-gate,
approval-ledger and compensation checks remain enforced. It requires an
`operator` actor, a durable lease, a matching mission/branch binding, and a
non-empty `reason`.

## Module and agent registry (C2)

`scripts/lib/module_registry.py` provides an immutable `ModuleRegistry` over
the declarative `ModuleManifest` and `AgentSpec` contracts (ADR-0013). It
rejects duplicate module or agent IDs, missing or cyclic module dependencies,
duplicate command declarations, unknown agent module references, and
oversized registries. Modules are exposed in deterministic ID order with a
dependency-first topological view; no dynamic registration, import,
entrypoint, path, or code execution is supported. Declarations grant no
authority, capability, mandate, scope, approval, or destructive permission.

- The local catalog `config/modules.json` is strict UTF-8 JSON of at most
  262,144 bytes. The closed envelope requires exactly `schema_version` (`1.0`),
  `modules`, and `agents`; it rejects unknown or missing fields, duplicate JSON
  keys, non-finite numbers, malformed contract envelopes, and secrets.
- `ModuleRegistry.validate_command_registry(registry)` requires exact equality
  between commands declared by module manifests and a `CommandRegistry`; the
  pilot composition in `command_pilot.py` applies this check before creating a
  `CommandService`. Audit and lease schemas are unchanged.
- `inspect_module_registry_readonly(path=None)` returns deterministic
  `modules` (`status`, `total`, `items`) and `agents` projections plus
  integrity errors without creating files, locks, or directories.
- `ObservationService` embeds top-level `modules` and `agents` projections and
  reports catalog/registry errors through `integrity.issues` (introduced in
  observation `schema_version` `1.2`). Catalog failure produces error
  projections, never fallback declarations.

## Module command bindings (C3)

`scripts/lib/module_bindings.py` provides immutable `BindingDescriptor`,
`ModuleCommandBinding`, and `ModuleBindingRegistry` values binding declared
`module_id` values to already registered `CommandSpec` objects in code.
Validation requires a known module, a command declared by that module, unique
command bindings, and exhaustiveness with `ModuleRegistry.commands()`; missing,
extra, duplicate, unknown, ambiguous/wrong-owner, malformed, or oversized plans
fail closed with `ModuleBindingError`. Bindings never import or execute modules,
load paths, plugins, or entrypoints, register handlers, mutate the
`CommandRegistry`, or grant capability, mandate, scope, budget, approval, or
destructive authority.

- The code-defined default plan binds `mission-core` to `branch.resume`.
  `build_pilot_bindings` constructs the immutable binding registry for the
  existing `resume_branch_spec`, and `build_pilot_command_service` derives its
  `CommandRegistry`, then revalidates exact coherence with `ModuleRegistry`.
  CommandService leases, idempotency, audit, and handler behavior are unchanged.
- `inspect_module_bindings_readonly(module_registry, plan=...)` returns a
  deterministic `bindings` projection (`status`, `total`, `items`) with
  `module_id` and `command` only, plus integrity errors, without I/O or
  mutation.
- `ObservationService` embeds top-level `bindings` alongside `modules` and
  `agents` (observation `schema_version` `1.3`) and reports binding errors
  through `integrity.issues` with source `bindings`. A catalog failure marks
  `bindings` as error without duplicating the catalog issue; never falls back.

## Compensation runner and controller (D1)

`scripts/lib/compensation_runner.py` (ADR-0014) provides the bounded,
fail-closed execution boundary for compensation adapters:

- Protocol identifier `pentx-compensation-runner/1`; execution modes
  `subprocess-spawn` (default) and `in-process-explicit` (explicit opt-in only).
- `SubprocessSpawnRunner` runs one spawned Python worker per operation without a
  shell, uses a sanitized environment, bounds request/response/stderr and JSON
  structure, scans payloads for secrets, enforces timeout and optional
  `cancel_event`, and terminates/kills/reaps the worker. Typed errors cover
  unavailable capabilities, timeout, cancellation, protocol violations, and
  adapter/worker failures.
- Adapters are selected by allowlisted name mapping to `module:Class`; the
  default allowlist is `noop` only. Invalid allowlists and import paths fail
  during construction.
- `build_compensation_runner(mode="in-process-explicit",
  allow_in_process=True)` is the only way to construct the diagnostic in-process
  runner; it is never an automatic fallback.

`CompensationController` uses the subprocess runner by default and accepts
`runner`, `adapter_name`, `adapter_allowlist`, `adapter_import_paths`,
`runner_mode`, and `allow_in_process`. An injected adapter object and an
injected runner are mutually exclusive; adapter objects remain an explicit
bounded-thread compatibility path traced as `in-process-explicit` with
`explicit_opt_in=true` and `fallback_used=false`.

- Simulation always invokes `adapter="noop"` through the runner, even when a
  real adapter is configured. Simulation failure never falls back to the real
  adapter and does not suspend the branch.
- Real execution without an adapter and without a runner default fails closed
  with `adapter_missing` before action execution. Runner failures map to
  `CompensationTimeoutError` or `CompensationExecutionError` with the runner
  reason code preserved.
- `CompensationResult.to_dict()` and journal `after` details include
  `execution_mode`, `explicit_opt_in`, and `fallback_used`; payloads, snapshots,
  targets, and secrets are not included.

## Deferred post-D4 contracts (proposals only — not implemented)

The following target semantics are proposals from D5 (docs-only lot in review,
base `main` `8bc510e`), inspired by concepts reviewed in `artex-phantom` without
importing AGPL code. ADR-0018 is Accepted as the decision framework/matrix;
ADR-0019 to ADR-0024 are **Proposed**. They are not part of S5, C1–C3, D5 code
(no runtime code exists in D5), or the current runtime, and they grant no
authority by themselves. Each requires acceptance of its ADR, a separate lot,
and fail-closed tests before implementation. The current runtime remains
single-agent, single-branch, with a closed static module catalog. D2c remains
deferred and ADR-0012 budgets are unchanged.

### E2a — Versioned scope proposals (`scope.propose`, ADR-0019, Proposed)

- The agent cannot mutate scope directly. It may only submit a `scope.propose`
  containing an explicit target, justification, and supporting evidence; LLM
  input is never authority.
- The scope is versioned; accepted proposals produce a new immutable version
  with mandate/scope/policy bindings, provenance, decision and audit linkage,
  using compare-and-swap (CAS) and rejecting stale, ambiguous or conflicting
  transitions.
- Auto-inclusion is allowed only when the target is already covered by the
  initial signed mandate. Any expansion beyond that mandate requires
  asynchronous operator approval; no mission executes against a proposed target
  before the relevant version is accepted.
- Any denylist entry or forbidden zone is rejected fail-closed, even with
  evidence or operator approval; only a separate explicit signed mandate change
  can alter that.
- The feature is off the hot path: gate p95 < 20 ms, and normal actions must not
  call the proposal service (R-22).

### E2b — Mandatory traffic proxy and replayable evidence (ADR-0020, Proposed)

- Only the E2b-capable execution profile enables mandatory proxying; every
  supported active network action traverses the central proxy, enforcing the
  active scope and rate limiting at the network boundary, independently of
  planner intent. Direct bypass or fallback is forbidden; a host unable to
  isolate traffic (e.g. plain Termux) marks E2b unavailable and fails closed.
- The proxy records durable, ordered, tamper-evident/hash-chained evidence
  suitable for offline `ObservationService`/report replay; evidence contains
  metadata, never raw payloads or secrets. Decision records are durable before
  forwarding and the outcome is recorded at the end. Missing policy, proxy
  unavailability, bypass or invalid evidence fails closed for active actions;
  audit/evidence failure blocks.
- Dedicated proxy budget: p95 < 50 ms CI loopback / < 150 ms Termux,
  end-to-end minus direct baseline, 20 samples after 2 warm-ups on a fixed local
  fixture; ADR-0012 budgets remain unchanged. TLS interception is out of scope;
  D2c audit is not modified (R-23).

### E3a — Sandboxed shell / Kali execution contract (ADR-0021, Proposed)

- Shell and Kali execution uses an ephemeral per-action container by default
  (no persistent container), read-only root, bounded workspace/tmpfs, and
  explicit CPU, memory, pids, time, filesystem and output/network bounds. The
  image is pinned by digest; startup/cleanup and orphan recovery are verified.
- Every execution is correlated with an active `BranchLease`, `ActorRef`, and
  `ExecutionContext.request_id`; stale leases, mismatched actors/missions, or
  missing correlation fail closed before execution.
- No host secrets, session credentials, host paths, or runtime/daemon socket
  are mounted; outputs are redacted and recorded as bounded evidence
  references. If the container/isolation capability is unavailable, E3a is
  unavailable and there is no host fallback (plain Termux cannot run E3a).
- ADR-0014 compensation is a separate bounded worker, not an OS sandbox;
  enforcing OS-level isolation is a precondition of E3a, not an ADR-0014 change.
- This contract is Proposed (conditional GO under container runtime and
  security review); current S5 execution paths are unchanged and no container
  sandbox is implemented (R-24/R-28).

### E3b — Two-stage dynamic tools, skills, and MCP (`tool.propose`, ADR-0022, Proposed)

- Stage 1: the agent may prototype only in the isolated sandbox via
  `tool.propose`; no prototype is loaded by the runtime or able to act outside
  the sandbox.
- Stage 2: the artifact is frozen and hashed, statically and supply-chain
  analysed (including AGPL/dependency bans), validated in the sandbox, and
  explicitly approved by an operator bound to the exact hashes.
- Promotion is declarative into `ModuleRegistry` only, bound to reviewed static
  handlers or the reviewed sandbox contract; there is no dynamic
  import/plugin/entrypoint execution and no implicit authority grant.
- MCP servers/tools are untrusted by default, never auto-launched, and go
  through the same promotion gate; revocation is immediate and fail-closed.
  Rejected or failed validation leaves the prototype unrunnable outside the
  sandbox. This is conditional GO after E3a/E2b; C2/C3 and ADR-0013 remain
  unchanged and no dynamic loading exists today (R-25).

### E1 — Persistent event-driven planner (ADR-0023, Proposed)

- Reference design: durable event-sourced planner state with explicit schema
  versions and canonical hashing, bindings to mandate, scope version, policy,
  budget, and graph/plan identity; deterministic replay of events uses no
  network, tools, or state mutations.
- Intent is durable before gate dispatch; dispatch/outcome events reconcile
  duplicates idempotently and one writer owns each planner stream via
  lease/epoch fencing. Stale writes and inconsistent/corrupt state fail closed
  (`Integrity-Error`) with no fallback; retention follows ADR-0015 and WAL/
  recovery remains ADR-0011.
- Gate, approval, lease and budget checks remain authoritative (ADR-0012,
  ADR-0014); the planner adds no authority. Planner p95 < 100 ms, graph budgets
  unchanged. Implementation is a separate lot after D5 (R-26).

### E4 — Bounded hierarchical orchestration (ADR-0024, Proposed, deferred after E1)

- Reference limits: `MAX_DEPTH = 2`, `MAX_FANOUT = 4`, `MAX_TOTAL_NODES = 21`,
  `MAX_ACTIVE_WORKERS = 4`, `DEFAULT_WORKER_LEASE_TTL = 30 s`,
  `MAX_WORKER_LEASE_TTL = 300 s`, `DEFAULT_WORK_ITEM_TIMEOUT = 60 s`,
  `MAX_WORK_ITEM_TIMEOUT = 300 s`. Child budgets are subdivided atomically and
  must not exceed the parent budget; no action bypasses the full gate/approval/
  lease checks, and results carry explicit mission, branch, actor and request
  identities.
- Stale results and mismatched identities are rejected; cancellation cascades
  stop/kill/reap and orphan recovery is verified. Implementation is deferred
  after E1; open-ended swarms and ambient identity are excluded (R-26/R-18).

## Gate pipeline

Input:

```json
{
  "mandate": {"mandate_id": "mnd_01", "signature": "hmac-sha256:..."},
  "action": {"action_id": "http_probe", "tier": 1, "target": "https://app.example.test"},
  "scope_context": {"root": "app.example.test", "pinned_ips": ["203.0.113.10"]},
  "budget_reservation": {"requests": 4, "concurrency": 1},
  "confidence": 0.91,
  "policy_version": "gate-1.0",
  "epoch": 7
}
```

Output:

```json
{
  "decision": "allow",
  "reason": "in_scope_in_budget_tier_allowed",
  "constraints": {"max_requests": 4, "no_redirect_off_scope": true},
  "policy_version": "gate-1.0",
  "epoch": 7,
  "cache_key": "sha256:..."
}
```

Rules:

- Unknown/missing fields → `deny`.
- The gate MUST NOT call a tool.
- The gate MUST NOT return `allow` if any of mandate, scope, budget, tier,
  confidence, or evidence preconditions is unresolved.
- Cache hits must include the same policy version and epoch; otherwise
  re-evaluate.

Error codes: `mandate_invalid`, `mandate_expired`, `scope_unresolved`,
`scope_denied`, `budget_exceeded`, `tier_denied`, `confidence_too_low`,
`integrity_error`, `policy_changed`.

## Mandate verifier

`verify_mandate(mandate_bytes, key, now, policy_hash) -> VerifiedMandate | Error`

- Canonicalize once, verify signature, then parse.
- Check `expires_at`, `nonce`, `policy_hash`, and required fields.
- Never log the key or the raw signature.
- Errors are typed and fail closed.

## Scope resolver

`resolve(target, mandate, policy, now) -> ScopeDecision`

`ScopeDecision` includes `allowed`, `mode`, `matched_root`, `canonical_host`,
`pinned_ips`, `excluded_reason`, `attestation`, `ephemeral`, `labels` (for
example `Auto-Approved-Ephemeral`), `policy_version`, `epoch`.

- IDNA normalization before matching.
- Pin addresses; re-check before execution.
- Attestation must bind to the mandate nonce.
- Current S5 scope remains the signed mandate plus operator-approved amendments;
  `scope.propose` and versioned scope versions are deferred proposals only
  (ADR-0019, Proposed; no runtime change in D5).

`verify_ephemeral_attestation(target, mandate, now, tier=3, evidence...) ->
AttestationResult`

- Tier 3 requires both the signed `ephemeral: true` root declaration and a
  machine label, DNS TXT record, or HTTP header bound to the mandate nonce.
- Default TTL is 300 s, capped by the mandate expiry; an expired attestation
  fails closed. Success records `Auto-Approved-Ephemeral` with the evidence.

## Risk budget

`reserve(branch_id, estimate) -> Reservation | Error`

`settle(reservation_id, actual) -> Settlement | Error`

`release(reservation_id) -> None`

- Atomic and idempotent by reservation ID.
- `reserved + settled` never exceeds limits.
- Detection score updates are monotonic within an observation window and
  versioned by policy.

## Planner

`plan(graph, goal_selector, budget, policy) -> Plan`

`Plan` includes `action`, `target`, `expected_cost`, `expected_value`, `tier`,
`min_confidence`, `reservation`, `alternatives`, `rationale`, `degraded`.

- Deterministic for the same inputs.
- Must not select an action with insufficient confidence or missing capability.
- Must not bypass the gate.

## Executor

`execute(action, constraints, dry_run) -> ActionResult`

- `dry_run=True` simulates and never invokes a destructive tool.
- Timeouts and output limits are mandatory.
- No `shell=True`; arguments are a list.
- Result includes stdout/stderr artifact references, exit code, timing, and
  redaction metadata.

## Action journal

`append(event) -> Hash`

`replay(mission_id) -> Iterator[Event]`

`verify() -> IntegrityStatus`

- Append before execution; settle after.
- Hash chain covers canonical JSON.
- Replay is idempotent.
- `IntegrityStatus` is `ok`, `truncated_tail`, or `corrupt` (fail closed).

## Asset graph

`apply(event) -> GraphVersion`

`get_node(id) -> Node`

`neighbors(node_id, dimension, type) -> Iterator[Edge]`

`invalidate(reason, scope) -> None`

- Mutation requires a journaled event.
- No secrets in any payload.
- Read-only mode after integrity error.

## Approval API

- `POST /v1/approvals/{id}/decision` and revoke require `Authorization: Bearer`.
- Health/read endpoints may require the same token; do not expose approvals
  without auth.
- Bind loopback only.
- Token at `~/.pentx/token`, `0600`.
- All mutations return an audit event ID.

## Reporting

`build_report(mission, graph, evidence, business_context) -> ReportBundle`

- `Confirmed` requires evidence.
- Redaction runs before persistence and rendering.
- HTML is escaped.
- The executive summary is one page and print-ready.
- No secrets in any output.
- New evidence-backed findings use schema v3 with an explicit
  `engagement_mode` (`client`, `lab`, or `ctf`) on both finding and artifact;
  invalid/missing modes, conflicting merges, and future schema versions fail
  closed. Legacy v2 findings without a mode remain valid and may render as
  `Confirmed` when their artifact validates.

## Evidence audit journal

`EvidenceAuditJournal(path)` (implementation `audit_journal.py`, compatibility
exports in `evidence_audit.py`) owns `evidence_audit.jsonl`:

- `SCHEMA_VERSION = 1`, `AUDIT_FILENAME = "evidence_audit.jsonl"`,
  `GENESIS_HASH = "0" * 64`; every canonical JSONL record carries
  `schema_version`, `seq`, `event_type`, `timestamp`, `artifact_id`,
  `artifact_hash`, `artifact_sha256`, `engagement_mode`, `result`, `details`,
  `prev_hash`, and `hash`.
- `append_event()` / `append()` lock and fsync private storage before success;
  `read_events()` and `verify_chain()` verify contiguous sequence numbers,
  canonical hashes, and JSON/schema shape without creating absent files.
- Raw or secret detail fields (`raw_output`, `payload`, `headers`, `cookies`,
  tokens, passwords, requests/responses, stdout/stderr, etc.) are rejected;
  nesting/items/string lengths are bounded. Typed failures are
  `AuditJournalError`, `IntegrityError`, and `JournalWriteError`.
- Store writes and prunes abort when journal verification or appending fails;
  read-only verification never creates `evidence_audit.jsonl` or
  `mission/retention.jsonl`.

## Error semantics

| Error | Behavior |
|---|---|
| `mandate_invalid` | Deny; operator action required |
| `scope_denied` | Deny; log reason |
| `budget_exceeded` | Suspend branch; notify |
| `tier_denied` | Suspend; request authorization |
| `confidence_too_low` | Choose disambiguation or suspend |
| `integrity_error` | Stop execution; read-only/simulation |
| `tool_unavailable` | Remove action; re-plan |
| `compensation_failed` | Notify; keep state; no further destructive action |
| `runtime_contract_invalid` | Reject value/operation before persistence or execution |

## Timeouts and resource limits

- Tool subprocesses: explicit timeout and output cap.
- Graph operations: bounded by ADR-0012.
- API requests: small body size, rate-limited.
- Journal writes: short critical section; fsync before execution.
