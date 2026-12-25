# Interfaces and contracts

These are target contracts. Implementations may use Python function/class
interfaces, but the semantics are normative.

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
and atomic epoch changes are implemented by later command services under
ADR-0011.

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
