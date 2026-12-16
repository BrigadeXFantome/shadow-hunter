# Dashboard

## Purpose

Give the operator a real-time, honest view of what the agent is doing, why it is
doing it, and when it needs input.

## Views

### Mission

- Mode: Co-Pilot / Auto-Pilot (persistent label).
- Mission and branch states.
- Current action, target, tier, cost, rationale, alternatives.
- Pending approvals and suspension reasons.

### Budget and risk

- Requests/concurrency remaining.
- Detection score and circuit-breaker state.
- Destructive potential.
- Budget epoch and policy version.

### Graph

- Node/edge counts and graph version.
- Confidence and conflicts summary.
- Degraded/performance mode.
- Integrity status.

### Evidence and report

- Confirmed/suspected/simulated/denied counts.
- Evidence artifact links (local, restricted).
- Executive summary link.

## Color convention

| Color | Meaning |
|---|---|
| Blue | Active |
| Yellow | Contextual |
| Red | Ephemeral / Tier 3 risk |

Color is never the only signal; include text and icons for accessibility.

## Safety

- Never display tokens, keys, cookies, authorization headers, or raw credentials.
- Do not show raw evidence inline; link to a restricted local file.
- A stale data indicator is required if the dashboard disconnects.
- The dashboard cannot approve destructive actions without the normal auth and
  blast-radius display.

## Executive summary

- One page, print-ready HTML.
- PDF optional.
- Includes scope/authorization, confirmed findings, statuses, business impact
  labels/ranges, data gaps, and limitations.

## Operational notes

- Local Web dashboard binds loopback; remote access is out of scope.
- CLI view is the fallback on Termux.
- The dashboard reads from the journal/graph; it does not execute actions.
