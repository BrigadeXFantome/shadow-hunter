# ADR-0009 — Autonomy modes and operator UX

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

The current `assisted`/`full` modes are framed around a single plan approval.
They do not express branch-level suspension, strategic shifts, or the operator's
real-time view of budget, confidence, and risk. The UI is mostly static reports,
and the approval API is unauthenticated.

The operator needs a clear mental model of what the agent is doing and when it
will stop for input.

## Decision drivers

- Default to safe, supervised autonomy.
- Avoid stopping the whole mission for a local issue.
- Make risk and budget visible.
- Provide a print-ready executive summary.
- Keep the operator's authority explicit.

## Considered options

1. **Fully automatic by default.** Fast but unsafe for production-adjacent
   targets.
2. **Manual approval for every action.** Safe but unusable.
3. **Co-Pilot default + opt-in Auto-Pilot + branch suspension.** Chosen.
4. **Separate UI product.** Too much scope for this program.

## Decision outcome

### Modes

- **Co-Pilot (default).** The agent executes tactical actions within the
  mandate. It suspends the affected branch for operator input on:
  - scope extension;
  - tier increase;
  - 80% budget consumption;
  - destructive batch;
  - mandate/policy change;
  - a confidence threshold that cannot be resolved by disambiguation.
  Other branches may continue.
- **Auto-Pilot (opt-in).** The agent executes within the signed mandate without
  per-branch confirmation, but still suspends at 100% budget, on integrity
  errors, and on any condition the mandate explicitly marks as requiring human
  input. It is visibly labeled in the dashboard and reports.
- Switching modes requires an explicit operator action and a mandate that allows
  it. The agent MUST NOT switch itself to Auto-Pilot.

### Operator surface

- **Dashboard** (CLI and optional local Web):
  - mission/branch state, current action, alternatives, cost, and rationale;
  - budget remaining, detection score, circuit-breaker state;
  - graph size/version and confidence/conflict summary;
  - pending approvals and suspension reasons;
  - evidence and report links.
- **Color convention**: blue = active, yellow = contextual, red =
  ephemeral/Tier 3 risk. Color is not the only signal; text and icons are
  required for accessibility.
- **Executive summary**: a one-page, print-ready HTML view. PDF export is
  optional. It includes scope, authorization, confirmed findings, evidence
  status, business impact labels/ranges, and data gaps.
- **Approval API**: authenticated with a local token stored at
  `~/.pentx/token` with `0600` permissions. It binds to loopback only. The CLI
  detects a missing token and prints the exact `pentx auth init` command.
- **Notifications**: suspension, integrity error, compensation failure, and
  budget exhaustion are operator-visible and journaled.

## Consequences

### Positive

- Safe default with meaningful tactical autonomy.
- Local problems do not stop unrelated work.
- The operator can see why the agent is doing something.
- Reports are usable by technical and business audiences.

### Negative

- More UI state and notification logic.
- Operators must manage a token and mode switches.
- Branch suspension semantics require careful implementation.

### Risks

- **Notification fatigue.** Mitigation: batch destructive requests and show
  blast radius; reserve high-priority alerts for integrity/compensation failures.
- **Token mishandling.** Mitigation: `0600`, no env vars, no logs, clear errors.
- **Mode confusion.** Mitigation: persistent mode label and audit events.

## Security and operational impact

- Failure mode: missing token → API refuses; missing mode authorization → deny.
- The dashboard MUST NOT expose secrets or raw credentials.
- The executive summary MUST NOT claim confirmed findings without evidence.

## Compliance tests

- Co-Pilot suspends only the affected branch on a tier increase.
- Auto-Pilot still stops at 100% budget and on integrity errors.
- The agent cannot switch to Auto-Pilot without an operator event.
- The API rejects missing/invalid tokens and never logs the token.
- The dashboard shows mode, budget, detection score, and suspension reason.
- The executive summary labels business impact and evidence status.
- Colors are accompanied by text.

## Links

- [`../design/interfaces.md`](../design/interfaces.md)
- [`../ops/dashboard.md`](../ops/dashboard.md)
- ADR-0001, ADR-0003, ADR-0004, ADR-0010
- Code: `mission.py`, `approval_api.py`, `approval_client.py`, `report_gen.py`
- Tests: `test_cli_mission.py`, `test_approval_api.py`, `test_report_gen.py`
