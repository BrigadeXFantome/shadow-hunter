# ADR-0022 — Two-stage dynamic tools, skills, and MCP promotion

- **Status:** Proposed — not implemented / deferred
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current runtime has a closed, static module catalog: `ModuleRegistry` and
`ModuleBindings` validate declarative manifests and immutable bindings but never
import or execute declared modules, agents, entrypoints, or paths (ADR-0013/C2/C3).
Allowing an agent to generate tools, skills, or MCP integrations could speed up
specialized work, but direct loading of generated code or descriptors would
bypass review, grant ambient authority, and create a supply-chain path.

ADR-0018 selects E3b conditionally after E3a (ADR-0021) and E2b (ADR-0020),
with R-25 (malicious or unanalysed dynamic tool promoted) as its primary risk.
This ADR defines a two-stage lifecycle that keeps prototypes isolated and makes
promotion declarative and operator-approved.

## Decision drivers

- Keep arbitrary generated code unable to reach production state, host secrets,
  or the module registry during prototyping.
- Require static analysis, sandbox validation, and explicit operator approval
  bound to immutable content hashes before any promotion.
- Preserve ADR-0013/C2/C3: no runtime dynamic import, plugin loading, or ambient
  authority; promotion creates only declarative catalog metadata bound to
  reviewed handlers.
- Keep MCP prompts/tool output untrusted; no automatic approval or network
  connection.
- Reject forbidden licenses/AGPL code and untracked dependencies.
- Bound artifact sizes, analysis time, tests, catalog growth, and evidence.
- Remain off the hot path and leave ADR-0012 performance budgets unchanged.
- Fail closed on any hash mismatch, tampering, revocation, or failed analysis.

## Considered options

1. **Direct dynamic loading of generated tools/MCP descriptors.** Rejected:
   bypasses review, creates arbitrary code execution, and conflicts with C2/C3.
2. **Sandbox-only prototypes with no promotion.** Safe but does not deliver a
   reusable reviewed tool; chosen only as stage 1, not the complete lifecycle.
3. **Two stages: isolated prototype via `tool.propose`, then offline static
   analysis/validation plus explicit operator approval and declarative
   promotion.** Chosen.
4. **Auto-approve tools whose sandbox tests pass.** Rejected: tests cannot prove
   absence of malicious behavior or authority misuse.

## Decision outcome

### Stage 1 — sandbox prototype via `tool.propose`

- The agent submits a `tool.propose` request with an immutable proposal ID,
  mission/branch/actor/request correlation, manifest draft, and generated code/
  configuration/artifacts as bounded content-addressed inputs. Incomplete,
  oversized, or ambiguous proposals are rejected.
- Prototyping runs ONLY inside the ADR-0021 ephemeral sandbox. A prototype MUST
  NOT be imported, loaded, executed, or referenced by the normal runtime,
  `ModuleRegistry`, command service, mission executor, or ObservationService.
  It cannot read host files/secrets, write mission state, or spawn host
  processes; it has no target network by default. Any sandbox network test uses
  loopback fixtures; any target test must pass the normal gate/scope/budget and
  ADR-0020 proxy, and remains observational only.
- Sandbox outputs (logs, test results, analysis inputs) are bounded, redacted
  secret-free evidence references. Prototype state is destroyed with the
  sandbox; only the immutable proposal package and its bounded evidence remain
  eligible for stage 2 review.
- Stage 1 completion NEVER makes a prototype runnable outside the sandbox.

### Stage 2 — analysis, validation, approval, and declarative promotion

Promotion requires ALL of the following, with no shortcut:

1. **Freeze and hash** the proposal package, manifest, and artifacts. Any later
   byte change produces a different hash and invalidates prior analysis and
   approval.
2. **Static and supply-chain analysis** in an offline isolated analysis path:
   strict manifest/schema validation; forbidden-operation and obfuscation
   detection (host filesystem, container runtime socket, secret access,
   dynamic import/eval of unreviewed code, direct network/egress, privilege
   escalation); dependency inventory and version/license/provenance checks;
   reject AGPL or unknown/incompatible code and new runtime dependencies not
   authorized by an ADR. MCP descriptors are validated as declarative schemas;
   prompts or server instructions are untrusted content, not approval.
3. **Sandbox validation** under ADR-0021 with tiny hard limits and offline/
   loopback-only fixtures: schema/output conformance, resource ceilings, failure
   modes, secret/output scanning, and denial of host/network escape. Failures
   leave the proposal rejected and unrunnable.
4. **Explicit operator approval.** The operator reviews the manifest,
   capabilities, diffs, analysis/test evidence, and residual risks. Approval
   binds the exact package hash, manifest hash, and analysis report hash.
   Approval MUST be asynchronous, audited, and revocable; agent output, passing
   tests, or elapsed time MUST NOT auto-approve.
5. **Declarative promotion.** Only after approval may the system create an
   immutable declarative entry in the static module catalog/`ModuleRegistry`
   (subject to ADR-0013 validation and catalog hash/versioning). The entry MUST
   reference only already-reviewed, statically shipped handlers/bindings or the
   approved sandbox execution contract; it MUST NOT contain arbitrary host
   paths, URLs, inline executable code, dynamic imports, plugin loaders, or
   credentials. Promoted entries grant no authority: every invocation still
   passes mandate, scope, risk budget, approvals, gate, and evidence checks.
6. **Audit and revocation.** Approval, rejection, promotion, and revocation are
   recorded as bounded, secret-free audit evidence before the catalog change is
   visible. Revocation removes the entry from active catalog resolution,
   cancels/stops running instances, preserves evidence, and fails closed for
   stale references. Tampered package/evidence/catalog state is an
   `Integrity-Error`.

- MCP integrations remain declarative wrappers around a reviewed transport/
  handler; no MCP server is launched or downloaded automatically. Any remote MCP
  endpoint must be explicitly configured/approved and reached only through
  ADR-0020 with its own policy and credential-free manifest.
- Dynamic additions MUST be bounded: package size, file count, code size,
  dependency count, analysis time, test time, output size, catalog entries, and
  audit/evidence volume. Existing ADR-0015 retention applies; D2c remains
  deferred and no parallel audit-chain rotation is introduced.
- Analysis, tests, and approval are offline/operator processes, not hot-path
  work. Promotion MUST NOT change graph/planner/gate budgets. Implementation PRs
  report package-limit, analysis-time, sandbox-validation, and promotion
  measurements.

## Consequences

### Positive

- Agents can prototype new tools/skills/MCP integrations without gaining
  execution authority or touching the runtime.
- Promotion is reviewable, hash-bound, reversible, and entirely declarative,
  preserving C2/C3 guarantees.
- Forbidden licenses/dependencies and malicious or obfuscated code are rejected
  before the catalog changes.

### Negative

- Promotion is deliberately slow and requires operator effort.
- Many useful prototypes may remain sandbox-only because reviewed static
  handlers are required for promotion.
- Additional analysis, evidence, and catalog review tooling is needed.

### Risks

- **R-25 — malicious or unanalysed dynamic tool promoted.** Mitigation:
  sandbox-only stage 1, mandatory static analysis/tests, explicit hash-bound
  approval, declarative reviewed-handler promotion, revocation.
- **Analysis bypass via obfuscation or supply chain.** Mitigation: unseen
  dependencies and obfuscated/forbidden behavior reject; provenance/license
  checks and offline analysis; no auto-approval.
- **Approval replay or content swap.** Mitigation: freeze exact hashes; approval
  binds all hashes; any change requires re-analysis/re-approval.
- **Unbounded artifacts/evidence or catalog growth.** Mitigation: explicit
  limits, ADR-0015 retention, and bounded catalog entries.
- **MCP prompt injection or covert network.** Mitigation: untrusted-content
  handling, declarative validation, no auto-launch, proxy-only approved
  endpoints.

## Security and operational impact

- **Threat model impact:** generated artifacts, third-party MCP content, and
  operator review workflow become untrusted inputs; the sandbox and static
  analysis path are security boundaries. Promoted entries remain declarative
  and authority-neutral.
- **Failure mode and fail-closed behavior:** missing/mismatched hashes, failed
  analysis or tests, unavailable sandbox, forbidden code/license/dependency,
  missing or stale approval, catalog conflict, tampering, or revocation denies
  prototype exit and/or promotion; a rejected or tampered tool never runs
  outside the sandbox. Runtime invocation still fails closed if any safety check
  fails.
- **Operator-visible changes:** review queue with manifest/capabilities/diffs,
  analysis/test reports, exact hashes, approval/revocation controls, and
  catalog provenance.
- **Migration and rollback:** no runtime change under this docs-only ADR.
  Disabling E3b removes dynamic promotion without altering existing static
  modules; promoted entries can be revoked without deleting evidence.

## Compliance tests

- `tool.propose` accepts bounded artifacts and runs only in ADR-0021 sandbox;
  prototypes cannot be loaded/imported by runtime, registry, command service,
  or mission execution, and cannot access host FS/secrets or target network
  without normal gating/proxy.
- Oversized/malformed proposals, illegal paths, symlinks, archive traversal,
  and secret-bearing artifacts are rejected or safely bounded.
- Static analysis rejects forbidden host/container/network/secret operations,
  dynamic imports, obfuscation, unknown/AGPL dependencies, schema violations,
  and unauthorised runtime dependencies; tests cover false claims and MCP
  prompt-injection content.
- Sandbox validation enforces resource/output limits, offline/loopback fixture
  constraints, exit/failure handling, and secret-free evidence.
- Approval binds exact package/manifest/analysis hashes; mutation after approval,
  cross-proposal approval reuse, stale/expired approval, or agent/test output
  cannot promote.
- Promotion creates only declarative reviewed-handler entries via ADR-0013;
  arbitrary code/paths/URLs/credentials are rejected, catalog hash changes
  atomically, and no dynamic import/plugin loader exists.
- Revocation/tampering removes active resolution, stops running instances,
  preserves evidence, and rejects stale/tampered references fail-closed.
- Audit/evidence is bounded and secret-free, persists before promotion is
  visible, and respects ADR-0015 retention without parallel chain rotation.
- Analysis/promotion paths have no hot-path effect; ADR-0012 budgets remain
  unchanged; implementation reports artifact/analysis/test limits and timings.

## Links

- Related ADRs: [ADR-0010](0010-evidence-integrity-and-reporting.md),
  [ADR-0012](0012-performance-and-benchmark-policy.md),
  [ADR-0013](0013-runtime-contracts.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0017](0017-findings-schema-v3-engagement-mode-and-evidence-audit.md),
  [ADR-0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md),
  [ADR-0020](0020-mandatory-traffic-proxy-and-replayable-evidence.md),
  [ADR-0021](0021-sandboxed-shell-kali-execution-contract.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md),
  [threat model](../design/threat-model.md),
  [testing](../dev/testing.md)
- Plan: [risks](../plan/risks.md) (R-25),
  [acceptance criteria](../plan/acceptance-criteria.md),
  [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0022](../plan/adr-0022-summary.md)
