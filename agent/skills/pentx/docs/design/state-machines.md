# State machines

## Mission

```mermaid
stateDiagram-v2
  [*] --> Created
  Created --> AwaitingMandate
  AwaitingMandate --> Active: valid mandate
  AwaitingMandate --> Denied: missing/invalid mandate
  Active --> Suspended: integrity error / global budget
  Active --> Paused: operator pause
  Paused --> Active: operator resume
  Suspended --> Active: recovery verified
  Suspended --> ReadOnly: unrecoverable integrity error
  Active --> Completed: goal reached / budget closed
  Active --> Aborted: operator abort
  Completed --> [*]
  Aborted --> [*]
  ReadOnly --> [*]
```

Mission-level suspension is reserved for integrity errors, global budget
exhaustion, or operator action. A branch-level issue must not stop the mission.

## Branch

```mermaid
stateDiagram-v2
  [*] --> Planned
  Planned --> Active: gate allows
  Active --> Suspended: scope extension / tier increase / 80% budget / destructive batch / policy change
  Suspended --> Resuming: operator decision
  Resuming --> Active: decision approved and checks pass
  Resuming --> ClosedDenied: decision denied
  Active --> Completed: goal reached
  Active --> Failed: unrecoverable error
  Completed --> [*]
  ClosedDenied --> [*]
  Failed --> [*]
```

Other branches remain `Active` when one branch suspends.

## Approval

```mermaid
stateDiagram-v2
  [*] --> Requested
  Requested --> Approved: valid operator decision
  Requested --> Denied: operator deny
  Approved --> Consumed: action executes once
  Approved --> Expired: TTL elapsed
  Approved --> Revoked: operator revoke
  Consumed --> [*]
  Denied --> [*]
  Expired --> [*]
  Revoked --> [*]
```

`Approved` is not eternal: it is bounded by TTL, use count, mandate, and action
fingerprint. Replay is denied.

## Risk budget

```mermaid
stateDiagram-v2
  [*] --> Calibrating
  Calibrating --> Ready: baseline complete
  Calibrating --> Degraded: timeout/failure (1 req/s fallback)
  Ready --> Reserved: planner reservation
  Reserved --> Settled: action result
  Reserved --> Released: action cancelled
  Settled --> Ready: budget remains
  Ready --> CircuitBroken: detection ceiling
  CircuitBroken --> CoolingDown
  CoolingDown --> Ready: score recovered
  Ready --> Suspended80: 80% consumed (Co-Pilot)
  Suspended80 --> Ready: operator decision
  Suspended80 --> Exhausted: 100% consumed
  Degraded --> Reserved: safe budget only
  Exhausted --> [*]
```

`Degraded` is a performance/calibration mode, not a safety bypass.

## Destruction window

```mermaid
stateDiagram-v2
  [*] --> Proposed
  Proposed --> Signed: operator signs target/theme/time
  Signed --> Active: window start and mandate valid
  Active --> Consumed: batch executed
  Active --> Expired: window end
  Proposed --> Denied: operator deny
  Consumed --> [*]
  Expired --> [*]
  Denied --> [*]
```

A window is single-use, bound to the mandate nonce, and checked per action.

## Graph lifecycle

```mermaid
stateDiagram-v2
  [*] --> Loading
  Loading --> Replaying: snapshot loaded
  Loading --> Replaying: no snapshot
  Replaying --> Ready: hash chain valid
  Replaying --> IntegrityError: hash mismatch
  Ready --> Applying: new event
  Applying --> Ready: applied + journaled
  Applying --> IntegrityError: write/validation failure
  IntegrityError --> ReadOnly
  ReadOnly --> [*]
```

`IntegrityError` stops mutation. Recovery is an explicit operator action.

## Agent mode

```mermaid
stateDiagram-v2
  [*] --> CoPilot
  CoPilot --> AutoPilot: operator opt-in + mandate allows
  AutoPilot --> CoPilot: operator switch / mandate end
  CoPilot --> SuspendedBranch: strategic condition
  AutoPilot --> SuspendedBranch: strategic condition not delegated
  SuspendedBranch --> CoPilot: operator decision
  CoPilot --> [*]: mission end
  AutoPilot --> [*]: mission end
```

The agent cannot transition itself to `AutoPilot`.
