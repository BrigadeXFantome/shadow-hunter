# ADR-0021 — Sandboxed shell and Kali execution contract

- **Status:** Proposed
- **Date:** 2026-12-30
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Shell commands and Kali tools currently execute through phase helpers and the
legacy wrapper harness. The compensation runner (ADR-0014) adds bounded
subprocess isolation, allowlists, timeouts, and secret scanning, but it is not
an OS sandbox (R-28). A buggy or compromised command can still access host
files, environment credentials, network routes, or remain alive after a lease
is lost.

ADR-0018 selects E3a conditionally, gated on an available container runtime
and a dedicated security review, with R-24 (sandbox escape/untraced action) and
R-28 (compensation runner is not an OS sandbox) as its primary risks. This ADR
defines the execution contract only; it does not implement a container runtime
or change current compensation behavior.

## Decision drivers

- Run shell and Kali commands in an ephemeral, isolated, resource-bounded
  environment without host secret/path access.
- Make every execution unambiguously attributable to a mission, branch, actor,
  and request, with stale leases denied before any process starts.
- Route target traffic through the scope-aware proxy (ADR-0020); deny direct
  egress.
- Preserve fail-closed behavior when containment cannot be enforced, especially
  on plain Termux hosts.
- Bound artifacts, logs, and outputs; never return raw secrets to the host.
- Keep ADR-0012 performance budgets unchanged and measure sandbox overhead in
  the implementation PR.
- Reuse ADR-0013 runtime contracts and ADR-0014 runner lifecycle semantics where
  applicable, without claiming ADR-0014 is a sandbox.

## Considered options

1. **Use the compensation runner as the sandbox.** Rejected: it lacks OS-level
   filesystem, network, process, and capability isolation (R-28).
2. **Chroot or host namespace without container/cgroup controls.** Rejected:
   weaker isolation, not portable, and difficult to prove resource limits.
3. **Ephemeral rootless container per execution with explicit resource,
   filesystem, network, and identity limits.** Chosen, conditional on the
   runtime enforcing those limits and passing security review.
4. **Remote sandbox service.** Rejected for E3a: expands trust and network
   boundary and conflicts with local-first operation; requires a separate ADR.

## Decision outcome

E3a.2 implements this contract through the strict rootless container backend
(`isolated-container`, assurance `os-isolated`) documented in
[ADR-0025](0025-adaptive-execution-profiles.md); any implementation MUST provide
an execution contract with all of the following properties:

- **Ephemeral isolated environment.** Each shell/Kali action runs in a fresh
  isolated container or equivalent OS sandbox, destroyed after the action.
  Bounded reuse within one active lease is allowed only if the policy explicitly
  allows it, state is non-persistent, and cleanup remains guaranteed. Running
  directly on the host is prohibited.
- **Runtime prerequisites.** The implementation MUST verify an approved
  container runtime and enforce namespaces/isolation, cgroup limits, restrictive
  seccomp/AppArmor (or documented equivalent), dropped Linux capabilities, and
  `no-new-privileges`. If any prerequisite is missing or unenforceable, the
  action is denied before execution. Plain Termux/Android hosts without such a
  runtime MUST report E3a unavailable and deny sandboxed execution; there is no
  host-shell fallback.
- **Correlation and authority.** Before creating or starting a sandbox, the
  contract MUST validate an active, unexpired `BranchLease` at the current epoch,
  a matching `ActorRef`, `mission_id`, `branch_id`, `ExecutionContext.request_id`,
  and `action_id`, plus mandate/scope/gate/budget approvals. Missing, stale,
  suspended, expired, wrong-actor, wrong-branch, or ambiguous context denies
  execution. Correlation labels are attached to the container and every
  lifecycle/evidence record; no ambient identity is inferred.
- **Filesystem isolation.** The container root filesystem is read-only. Only an
  explicitly created bounded temporary workspace and explicit read-only input
  artifacts may be mounted. Host home directories, SSH agents, runtime sockets
  (including the container daemon socket), credentials, `/proc` host views, and
  arbitrary host paths MUST NOT be mounted. Results are exported only through a
  bounded, allowlisted output path with filename/size/count limits and path
  traversal rejection.
- **Resource bounds.** Policy MUST define and enforce hard ceilings for CPU,
  memory, process/thread count (`pids`), wall-clock and CPU time, workspace/
  filesystem bytes, open files, and output/artifact bytes per stream. Network
  rate/concurrency bounds come from ADR-0003 and ADR-0020. Missing, negative,
  non-finite, or above-hard-maximum limits reject the execution. Exceeding a
  limit terminates the sandbox and returns a typed failure; partial output is
  marked incomplete, never treated as success.
- **No direct network.** The sandbox has no direct target route; all target
  traffic must traverse the mandatory proxy via ADR-0020 with active-scope
  filtering, DNS pinning, rate limits, and replayable evidence. Host networking
  is forbidden. Unsupported protocols fail closed; there is no fallback to host
  networking.
- **No host secrets.** Host environment variables, tokens, cookies, keys, SSH
  agents, and credential files are not inherited. Only explicitly approved,
  short-lived, action-scoped inputs may be injected when required, without
  appearing in command lines, logs, evidence, or artifact names; they are
  destroyed with the sandbox. Outputs are secret-scanned and redacted before
  export, following ADR-0010/0017 bounds; suspected secrets are dropped or
  replaced, never returned raw.
- **Images and tooling.** Only pre-approved images pinned by immutable digest
  may run; mutable tags and unverified images are rejected. Image provenance and
  digest are recorded. Network pulls during an active action are prohibited
  unless a separate approved provisioning step performed them. Commands use an
  argv/exec contract against the sandbox runtime; host `shell=True` is never used.
  Intentional shell syntax runs only inside the container.
- **Lifecycle, cancellation, and cleanup.** Timeout, cancellation, budget
  exhaustion, lease expiration, branch suspension, or integrity failure triggers
  escalated stop/kill/reap, container removal, and workspace/volume deletion
  with verification that no process or mount remains. Crash/startup recovery
  identifies contract-labelled containers from incomplete runs and removes/kills
  them before accepting new work. Cleanup failure is an operator-visible
  fail-closed error that blocks new sandbox starts.
- **Execution backend and evidence.** The existing ADR-0014 compensation runner
  remains a separate bounded subprocess mechanism and MUST NOT be presented as
  this OS sandbox. E3a evidence records sandbox start/stop, image digest, bounds,
  correlation IDs, exit status, byte counts, redaction outcome, and cleanup
  result as bounded content-addressed references; no secrets or unbounded raw
  output are stored. D2c remains deferred and no generic audit-chain rotation is
  introduced.

## Consequences

### Positive

- Shell/Kali execution gains a clear, reviewable isolation boundary with
  explicit resource and egress controls.
- Stale or mismatched authority cannot start a sandbox, and every resource is
  cleaned up on cancellation or crash recovery.
- Host secrets and arbitrary host paths are excluded by contract.
- Unsupported hosts fail closed instead of silently using weaker isolation.

### Negative

- Requires a capable container runtime and excludes plain Termux from E3a full
  sandbox execution until an approved runtime boundary exists.
- Container startup, image management, and cleanup add operational complexity
  and latency.
- Strict limits can fail long-running tools earlier than before.

### Risks

- **R-24 — sandbox escape or untraced action.** Mitigation: rootless/ephemeral
  isolation, minimal mounts, dropped capabilities, verified runtime, correlation
  checks, cleanup tests, and security review gate.
- **R-28 — confusion with compensation-runner isolation.** Mitigation: explicit
  separation; compensation runner is not described as an OS sandbox and does not
  inherit E3a guarantees.
- **Resource/network escape through misconfiguration.** Mitigation: mandatory
  validated hard limits and proxy-only routing, with fail-closed on unsupported
  configuration.
- **Secret leak via outputs or mounts.** Mitigation: no host secret mounts,
  explicit scoped injection, bounded redaction/scanning, secret-free evidence.
- **Orphan processes after crash.** Mitigation: labels, startup reconciliation,
  kill/reap verification, and cleanup-failure blocking.

## Security and operational impact

- **Threat model impact:** adds an isolated execution boundary and a new
  high-value runtime dependency. Threat actors include compromised tools and
  malicious target output; host compromise must require breaking container,
  cgroup, mount, and network boundaries, not merely a wrapper bug.
- **Failure mode and fail-closed behavior:** missing runtime/cgroup/seccomp/
  image digest, stale lease/actor/mission/request, unavailable proxy, limit
  validation failure, cleanup failure, or evidence corruption denies start or
  terminates execution. No host fallback, no shared host namespace, no direct
  egress.
- **Operator-visible changes:** sandbox availability/status, image digests,
  resource ceilings, active/denied/cleanup-failed runs, correlation and typed
  failures.
- **Migration and rollback:** no runtime change under this docs-only ADR.
  Enabling E3a is opt-in per execution profile; disabling it returns command
  execution to the existing documented paths without converting old sandbox
  evidence into host evidence.

## Compliance tests

- On a supported runtime, a shell/Kali action runs only inside an ephemeral
  container with read-only root, bounded workspace, dropped capabilities, and
  no host mounts/sockets/credentials; tests assert inaccessible host paths,
  environment secrets, and container-daemon sockets.
- Missing/stale/expired/suspended lease, mismatched actor/branch/mission/
  request, or absent correlation denies before container start; lease loss
  during execution kills and reaps the sandbox.
- CPU, memory, pids, wall-time, filesystem, open-file, and output/artifact
  ceilings are enforced with tiny test values; missing/invalid/excessive limits
  deny; limit breach returns typed failure and marks output incomplete.
- Direct network is unavailable and cannot be enabled; target traffic traverses
  the ADR-0020 proxy and bypass attempts fail closed. Unsupported protocols are
  denied.
- Image digest mismatch/mutable tag/unapproved image denies; no runtime pull is
  attempted during an action.
- Outputs are size-bounded, secret-scanned/redacted, path-traversal-safe, and
  stored as bounded references without raw secrets; evidence records are
  complete and tamper-evident.
- Timeout/cancel/integrity failure/cleanup failure escalates stop/kill/reap and
  deletes workspace/volumes; simulated crash startup kills labeled orphans;
  cleanup failure blocks new starts.
- On Termux or any host lacking enforceable isolation, E3a reports unavailable
  and denies execution with no host fallback; ADR-0014 runner tests remain green
  and unchanged in scope.
- Implementation PR reports sandbox startup/execution overhead, memory ceiling,
  and before/after benchmarks; ADR-0012 graph/planner/gate budgets remain
  unchanged and green.

## Links

- Related ADRs: [ADR-0003](0003-risk-budget-and-adaptive-noise.md),
  [ADR-0004](0004-destruction-tiers-and-branch-suspension.md),
  [ADR-0010](0010-evidence-integrity-and-reporting.md),
  [ADR-0012](0012-performance-and-benchmark-policy.md),
  [ADR-0013](0013-runtime-contracts.md),
  [ADR-0014](0014-compensation-runner-isolation.md),
  [ADR-0015](0015-storage-retention-compaction-and-config.md),
  [ADR-0018](0018-d5-post-d4-architecture-decision-and-performance-matrix.md),
  [ADR-0020](0020-mandatory-traffic-proxy-and-replayable-evidence.md),
  [ADR-0022](0022-two-stage-dynamic-tools-skills-mcp-promotion.md)
- Design: [architecture](../design/architecture.md),
  [interfaces](../design/interfaces.md),
  [threat model](../design/threat-model.md),
  [testing](../dev/testing.md)
- Implementation: [container backend](../../scripts/lib/container_backend.py),
  [container tests](../../scripts/tests/test_container_backend.py),
  [rootless CI workflow](../../../../../.github/workflows/e3a-container.yml)
- Plan: [risks](../plan/risks.md) (R-24, R-28),
  [acceptance criteria](../plan/acceptance-criteria.md),
  [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0021](../plan/adr-0021-summary.md)
