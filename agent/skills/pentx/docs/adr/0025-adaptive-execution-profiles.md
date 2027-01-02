# ADR-0025 — Adaptive execution profiles and bounded local tool launch

- **Status:** Accepted
- **Date:** 2026-12-31
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none
- **Related:** ADR-0018, ADR-0020, ADR-0021, ADR-0022

## Context and problem statement

Pentx must launch shell and tool commands on hosts where the approved isolated
container runtime required by [ADR-0021](0021-sandboxed-shell-kali-execution-contract.md)
is not available, including Termux and PRoot environments. Treating a
host-local launch as if it were isolated would silently weaken the contract:
the operator could believe that a process is sandboxed when it can read host
files, inherit host credentials, escape a process tree, or bypass traffic
controls. Conversely, refusing every tool launch on Termux would make the
mission runtime unusable.

The runtime needs one explicit, persistable decision about how tool commands
are executed, a backend identity distinct from the security assurance it
provides, and a bounded local launcher that fails closed instead of silently
falling back. E3a.0 captures that contract in documentation; E3a.1 implements
the first bounded local backend. E3a.2 implements the strict rootless isolated
container backend (`isolated-container`) with explicit authority, bounded
resources, redacted evidence and fail-closed cleanup; remote execution remains
deferred.

## Decision drivers

- Preserve ADR-0021's strict isolated contract: no host fallback for explicit
  `isolated`, and no false claim that a local process is sandboxed.
- Make the execution decision explicit and stable for the lifetime of a
  mission; a resumed mission must not silently change backend or assurance.
- Support Termux/Android and Linux hosts without relying on unavailable
  `setrlimit` controls or a container daemon.
- Keep commands shell-free, bounded in time and output, isolated in a process
  group, and cleaned up after timeout, cancellation, or spawn failure.
- Keep scope, mandate, gate, approval, traffic-proxy, and evidence controls
  outside the backend; execution profile selection never grants authority.
- Provide a side-effect-free capability probe and deterministic selection that
  operators can inspect and test without spawning a subprocess.
- Keep proxy environment injection explicit but never present it as OS-level
  egress enforcement.

## Considered options

1. **Require ADR-0021 isolation everywhere.** Rejected: blocks Termux/PRoot
   and every host without an approved container runtime, even for explicitly
   non-sandboxed local operation.
2. **Always run locally and label it constrained.** Rejected: ambiguous
   assurance and easy to confuse with isolation; explicit `isolated` requests
   would silently downgrade.
3. **Single unified backend with explicit profiles, a side-effect-free probe,
   and separate backend/assurance values.** Chosen: `local_constrained` is
   usable on Termux, `isolated` fails closed when unavailable, and `remote`
   stays deferred. `auto` selects only from capabilities that are actually
   available and records the result.
4. **Let each tool wrapper choose its own fallback.** Rejected: inconsistent
   process cleanup, environment leakage, and audit metadata; a wrapper could
   bypass the mission selection.

## Decision outcome

### Profiles, backend identity, and assurance

The supported execution-profile values are:

| Requested profile | Resolution |
|---|---|
| `isolated` | Select `isolated-container` with `os-isolated` assurance only when an explicitly approved, reachable and verified rootless container runtime is available; otherwise raise a fail-closed unavailable error before creating any container. MUST NOT fall back to `local_constrained`. |
| `local_constrained` | Select `local-process-group` with `non-sandboxed` assurance on the host. This is explicitly not a sandbox and has no host-isolation guarantee. |
| `auto` | Select the available isolated backend when one is approved and available; otherwise select `local_constrained` and record that reason. If neither is available, fail closed. |
| `remote` | Deferred. The `remote-deferred` identity is reserved but MUST fail closed as unavailable in E3a.2. |

There is no silent fallback from an unavailable explicit profile: selection
fails closed and records why. A backend name identifies the implementation
(`local-process-group`, `isolated-container`, `remote-deferred`), while
assurance identifies what the operator can rely on (`non-sandboxed` or
`os-isolated`). The two MUST NOT be conflated. Only an `isolated` selection
with `os-isolated` assurance is `sandboxed`; `local_constrained` is always
reported as non-sandboxed.

Profile selection MUST happen once at mission start, before side effects. The
requested profile, selected profile, backend name, assurance, sandboxed flag,
reason, and capability snapshot MUST be persisted in
`state.metadata["execution"]` and exposed through the mission execution
metadata. A resume MUST compare the persisted requested/selected/backend/
assurance values with the current selection and fail closed on conflict; an
explicit execution profile on resume must be repeated rather than inferred or
downgraded. A legacy state without execution metadata may adopt the current
selection once and persist it.

### Side-effect-free host probing

The host probe MUST read environment and filesystem facts without launching a
command or mutating the host. It detects platform, Termux, PRoot, and known
container runtime binaries for visibility only. Detecting a container runtime
does not make isolation available by itself: E3a.2 requires explicit operator
approval through `PENTX_ISOLATED_RUNTIME` (`podman` or `docker`) and a
digest-pinned `PENTX_ISOLATED_IMAGE`, plus the approved runtime binary, and
Termux/PRoot always report isolated execution unavailable. The backend verifies
rootless mode, cgroup v2, seccomp and user-namespace-backed isolation through a
bounded runtime info query before accepting work; AppArmor/SELinux enablement
is taken from runtime info when reported, otherwise from read-only host kernel
facts (`/sys/module/apparmor/parameters/enabled`, `/sys/fs/selinux/enforce`).
Rootless Podman/Docker may not attach an LSM profile to containers on
AppArmor hosts, so host-level enablement is accepted as defense in depth while
rootless user namespaces, seccomp, dropped capabilities, `no-new-privileges`,
read-only rootfs and `--network=none` remain mandatory. Probe output alone
grants no execution authority. An empty search path MUST NOT search the current
working directory.

### Unified bounded local backend

All local tool launches MUST pass through the unified execution request and
result contracts. A command string is parsed into an argv list with
`shell=False`; an argv list is validated as strings or paths. Empty commands,
NUL bytes, unsupported argument types, invalid timeouts, and invalid
environment mappings MUST be rejected before any process is spawned.

Every launch MUST:

- Use an allowlisted child environment plus explicit request overrides and
  fixture/test passthrough, and set `TMPDIR`, `TEMP`, and `TMP` to a private
  workspace. Inherited secrets such as arbitrary `LD_PRELOAD` or host-only
  credentials MUST NOT leak into the child.
- Support optional proxy injection (proxy variables and an empty `NO_PROXY`)
  when an explicit request proxy or proxy environment value is active. Proxy
  injection is for traffic routing only; it is not an OS-level egress firewall
  and MUST NOT be used to skip scope-mandated tool actions such as `nmap`.
- Run in its own process group on POSIX (or equivalent process group on
  Windows), close inherited file descriptors, and capture stdout and stderr
  with independent bounded buffers while continuing to drain both pipes.
- Enforce a finite wall-clock timeout without relying on `setrlimit` defaults
  on Termux. On timeout or lingering descendants, send `SIGTERM` to the
  process group, wait a bounded grace period, then send `SIGKILL`, reap the
  child, and verify cleanup.
- Remove an internally created workspace after the command finishes unless the
  caller supplied an explicit workspace. An explicit workspace is preserved.
- Return explicit result status: invalid commands/requests `2`, policy-blocked
  launches `126`, timeouts `124` with a `TIMEOUT after ...s` marker, and
  spawn/operational failures `1` with an `EXCEPTION:` diagnostic. Truncated
  output MUST be flagged per stream and in aggregate.

The local backend remains non-sandboxed and is subject to scope, mandate, risk
gate, approval, proxy, evidence, and network-policy controls enforced by the
mission/runtime layers. It MUST NOT bypass those controls and MUST fail closed
when the active network policy forbids subprocess execution.

### Isolated container backend (E3a.2)

The `isolated-container` backend is selected only for an `isolated` selection
with `os-isolated` assurance and an explicit approved runtime configuration. It
MUST fail closed without creating or starting a container when the runtime
approval is missing, the image is not pinned by `sha256` digest, rootless mode
is not proven, cgroup v2 is unavailable, seccomp is disabled, neither
runtime-reported nor host-level AppArmor/SELinux is enabled, or the runtime
binary is missing. Runtime verification
is repeated before each execution; startup failures return an explicit failure
and never fall back to `local_constrained`.

Each isolated `ExecutionRequest` carries explicit authority and correlation:
`ExecutionContext`, an active and unexpired `BranchLease` with its fencing
epoch, matching `ActorRef`, `mission_id`, `branch_id`, `request_id`, `action_id`
and mandate/scope/gate/budget approvals. Identity, holder, mission, branch and
approval mismatches are rejected before `create`; the lease and authority are
revalidated before `start` and near completion. `BranchLease` expiration,
release, stale epoch, wrong actor or missing approval is a typed `126` policy
block with no container creation. Correlation labels (`pentx.managed`,
`pentx.mission_id`, `pentx.branch_id`, `pentx.actor_id`, `pentx.request_id`,
`pentx.action_id`, `pentx.lease_id`, `pentx.lease_epoch`, `pentx.backend`,
`pentx.assurance`, `pentx.image`, owner PID and bounded container name) are
attached to every ephemeral container.

The container is created with `--pull=never`, a read-only root filesystem,
`--network=none`, dropped capabilities (`--cap-drop=ALL`),
`no-new-privileges`, a digest-pinned image, bounded CPU/memory/pids/open-files/
tmpfs limits, and only a bounded temporary workspace (mode `0700`) plus explicit
read-only input artifacts. Podman uses `--userns=keep-id` so the host user owns
the workspace; rootless Docker maps container uid 0 to the unprivileged host
user with all capabilities dropped. Host home directories, runtime sockets, credentials, `/proc`
host views and arbitrary host paths are never mounted. Environment variables
are explicit and filtered for secret material; host environment variables are
never inherited. Input artifacts reject symlinks, traversal, sensitive paths and
unsafe mount syntax. Direct target egress is blocked by `--network=none`;
ADR-0020 proxy integration remains the only allowed traffic path and an
unreachable proxy fails closed rather than allowing direct network access.

Outputs and artifacts are bounded per stream and by artifact count/bytes and
workspace bytes, secret-scanned and redacted through the findings-schema
redactor before being returned. Each regular artifact is recorded by relative
path, size, SHA-256 digest and source; an evidence digest binds correlation,
image digest, limits, redacted output hashes, artifacts and cleanup outcome.
Symlinks, non-regular files and filesystem boundary crossings fail closed.
Timeout triggers a bounded `stop`, `kill` fallback and `rm -f`; every lifecycle
path cleans up the container. Cleanup failure marks the result incomplete,
surfaces an operator-visible error and blocks all new container starts until
the failure is explicitly cleared. Startup reconciliation removes orphaned
`pentx.managed=true` containers whose owner process is gone while preserving
active owners, and reconciliation failure fails closed without creating a
container.

## Consequences

### Positive

- Termux and other hosts without an approved container runtime gain an
  explicit, usable local execution mode without weakening the isolated
  contract.
- Operators can see the backend and assurance actually selected and detect
  silent fallback before or during a resumed mission.
- A single launch path provides consistent process-group cleanup, bounded
  output, environment hygiene, and structured results across wrappers.
- Capability probing and profile selection are deterministic and testable
  without side effects.
- E3a.2 gives isolated execution an auditable rootless, digest-pinned, bounded
  container lifecycle with explicit lease/actor/action authority and fail-closed
  cleanup, reachable on Linux CI while remaining unavailable on Termux/PRoot.

### Negative

- `local_constrained` does not isolate filesystem, credentials, or kernel
  resources; operators must treat it as a trusted-host execution mode.
- E3a.2 requires a verified rootless runtime, cgroup v2, seccomp and
  AppArmor/SELinux enablement (from runtime info or host kernel facts);
  unsupported hosts still cannot use isolated execution, and remote execution
  remains deferred.
- E3a.3 adds a checksum-pinned loopback relay that bridges container
  `127.0.0.1` traffic to the host traffic proxy's Unix socket mounted
  read-only; relay loss, lease expiry, or timeout stops the container
  fail-closed, and host evidence records metadata only.
- Process-group and pipe-draining logic is more complex than a plain
  subprocess call, and output beyond the configured cap is intentionally lost
  after being drained.
- Persisted profile conflicts require an explicit operator decision rather
  than automatic migration.

### Risks

- **False sense of isolation.** Mitigation: distinct backend and assurance
  fields, `sandboxed = true` only for `os-isolated`, explicit non-sandboxed
  warnings, and fail-closed isolated/remote selection.
- **Secret or environment leakage to child tools.** Mitigation: allowlisted
  environment, explicit request overrides, private workspace temp variables,
  and tests asserting host secrets are absent.
- **Orphaned processes after timeout or cancellation.** Mitigation: separate
  process groups, TERM-to-KILL escalation, bounded grace, reaping, and tests
  with TERM-ignoring descendants.
- **Proxy misconception.** Mitigation: document that proxy injection is not
  egress enforcement and keep scope/traffic policy authoritative.
- **Resume drift or tampered metadata.** Mitigation: persist the complete
  selection and reject mismatched, incomplete, or invalid state.

## Security and operational impact

- **Threat model impact:** local execution deliberately expands the trusted
  computing base on hosts without an approved sandbox, while E3a.2 adds a
  rootless container boundary for isolated execution. Neither backend grants
  scope, gate, mandate, or approval authority. Command arguments are shell-free,
  output, artifacts, duration and resources are bounded, host credentials and
  runtime sockets are excluded, and cleanup failures block new isolated starts.
- **Failure mode and fail-closed behavior:** unavailable explicit profiles,
  policy-blocked subprocesses, invalid commands, invalid requests, spawn
  errors, missing working directories, workspace errors, and profile conflicts
  return explicit errors and do not execute the command. Timeout paths stop,
  kill, and reap the process group; cleanup failures are surfaced rather than
  reported as success.
- **Operator-visible changes:** `--execution-profile` accepts `auto`,
  `local_constrained`, `isolated`, and `remote`; `auto` is the default for
  compatibility. Selection metadata is persisted and exposed in mission
  execution metadata. `isolated` requires an explicitly approved and verified
  rootless runtime with a digest-pinned image; `remote` still fails closed as
  unavailable.
- **Migration and rollback:** existing missions without execution metadata
  adopt the current selection once; persisted missions require matching
  requested profile, selected profile, backend, and assurance on resume. A
  deployment can disable local tool launches through existing network-policy
  controls without changing the profile contract. Rolling back E3a.1 restores
  wrapper subprocess calls only if the explicit deployment decision accepts the
  loss of the unified backend controls.

## Compliance tests

- Capability probing spawns no subprocess, detects Termux/PRoot/container
  binaries without enabling isolation, and does not inspect the current
  directory for an empty search path.
- Profile selection returns `local_constrained` with `non-sandboxed` assurance
  for explicit local and available auto fallback, selects `isolated` for auto
  only when available, fails closed for explicit `isolated` and `remote`, and
  rejects unknown values.
- Mission startup persists the full execution selection, exposes it in
  execution metadata, rejects conflicting or tampered resume metadata, adopts
  legacy missing metadata once, and validates/applies provided branch-resume
  states.
- Command and request validation rejects empty/NUL/unsupported commands,
  invalid timeouts, and invalid environments with return code `2` before spawn.
- Child environment tests prove host secrets are not inherited, explicit
  request overrides win, temporary workspace variables are set, and proxy
  injection respects explicit values; network-policy tests prove blocked
  subprocesses return `126` without execution.
- Backend tests prove nonzero exits propagate, output remains bounded while
  large stdout/stderr streams are drained, explicit workspaces are preserved,
  owned workspaces are removed, and spawn/cwd failures return `1`.
- POSIX timeout tests prove TERM-ignoring descendants are killed after grace,
  reaped, and no longer alive, with return code `124` and a timeout marker.
- CLI tests prove `--execution-profile` defaults to `auto`, forwards valid
  choices, and rejects unknown values with exit code `2`.
- E3a.2 container tests prove runtime approval, rootless/cgroup v2/seccomp/LSM
  verification including host-level LSM fallback, digest-pinned images,
  authority/lease validation before create
  and near completion, strict container flags, read-only input mounts, secret
  redaction and output/artifact/workspace bounds, timeout stop/kill/rm, cleanup
  failure blocking, startup orphan reconciliation, and fail-closed runtime
  errors. Opt-in integration tests exercise a real rootless Podman/Docker
  runtime in CI; no test falls back to host networking or local execution.

## Links

- [ADR-0018 — D5 architecture framework](0018-d5-post-d4-architecture-decision-and-performance-matrix.md)
- [ADR-0020 — Mandatory traffic proxy and replayable evidence](0020-mandatory-traffic-proxy-and-replayable-evidence.md)
- [ADR-0021 — Sandboxed shell and Kali execution contract](0021-sandboxed-shell-kali-execution-contract.md)
- [ADR-0022 — Two-stage dynamic tools, skills, and MCP promotion](0022-two-stage-dynamic-tools-skills-mcp-promotion.md)
- [French summary](../plan/adr-0025-summary.md)
- [Program status](../plan/status.md)
- [Host capability probing](../../scripts/lib/host_capabilities.py)
- [Unified execution backend](../../scripts/lib/execution_backend.py)
- [Isolated container backend](../../scripts/lib/container_backend.py)
- [Adaptive execution tests](../../scripts/tests/test_adaptive_execution.py)
- [Container backend tests](../../scripts/tests/test_container_backend.py)
- [Rootless container CI workflow](../../../../../.github/workflows/e3a-container.yml)
