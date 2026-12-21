# Runbook — mission

## Before starting

1. Confirm written authorization for the target and scope.
2. Create/verify the mandate key and token:
   - `pentx mandate init`
   - `pentx auth init`
3. Create a mandate with explicit scope roots, tier limits, budget, and expiry:
   - interactive: `pentx mandate create --interactive` (review the summary sheet)
   - or form: `pentx mandate create --answers-file answers.json`
   - verify with `pentx mandate status`
4. Verify the target is in scope and not excluded (metadata/link-local/loopback).
5. Start the approval API only on loopback if external approval is needed.
6. Only for an explicit, audited exception, run with `--gate-absent` (mutually
   exclusive with `--mandate`; decisions are labelled `GateAbsent`). Never use
   legacy flags as an undeclared bypass.

## Start

```bash
python3 pentx.py https://target.example.test --mandate ~/.pentx/mandate.json
```

Expected states:

- `awaiting_mandate` — missing/invalid mandate; create it with
  `pentx mandate create --interactive` (a TTY prompts automatically when the
  default mandate is absent).
- `active` — gate allows with a verified signed mandate.
- `mandate_invalid` — signature, expiry, policy hash, key, or binding failure.
- `absent` — explicit `--gate-absent` run (audited with label `GateAbsent`).
- `suspended` — branch-level safety condition.
- `read_only` — integrity error.

## During the mission

- Watch budget remaining, detection score, and branch state.
- Co-Pilot suspends on scope extension, tier increase, 80% budget, destructive
  batch, or policy/mandate change.
- Only the affected branch suspends.
- Circuit breaker states are visible in mission state/report: `open` waits for
  cooldown and re-plans (no blind retry), `half_open` permits one recovery
  probe, `suspended` requires operator review/resume, and `stopped` requires a
  new mandate or explicit budget reset.
- Do not approve a destructive batch without reading the blast radius and
  compensation plan.
- Tier 3 signed windows are bound to the mandate, policy, theme, explicit
  targets/actions, time bounds, and use limit. Issue only after review
  (`pentx mandate window issue --mandate-file PATH --theme THEME --target
  TARGET --action ACTION --ttl TTL`), inspect with
  `pentx mandate window status [WINDOW_ID]`, and revoke immediately with
  `pentx mandate window revoke WINDOW_ID --reason TEXT`. Never share the
  printed window token; outside the declared scope, replay, or expiry denies.
- Review mandate amendment proposals before approving:
  `pentx mandate amendments --status proposed`, then
  `pentx mandate approve <ID>` or `pentx mandate reject <ID> --reason "..."`.
  Applying re-signs the mandate with a fresh nonce; inspect signed history with
  `pentx mandate history`. Auto-Pilot may auto-apply only bounded cases enabled
  by signed `autonomy.auto_approval`; exclusions and out-of-root additions still
  require the operator.

## Approval

- Interactive: follow the CLI prompt.
- External: use the authenticated API/CLI (see
  [`runbook-approval-api.md`](runbook-approval-api.md)).
- Deny/revoke stops the relevant branch immediately.
- Approvals expire and are single-use.

## Pause/resume/abort

- Pause: operator command (mission state `paused`).
- Resume: re-verify mandate/scope/policy, then resume. For a suspended branch,
  review remaining budget and detection score, then use the gate/controller
  branch resume API (`RiskGate.resume_branch` / `MissionController.resume_branch`).
  An open cooldown or a stopped/100% branch cannot be bypassed by resume.
- Abort: stop branches, flush journal, write a final status, preserve evidence.
- Never delete the journal/ledger to "fix" a state.

## Break-glass

- Break-glass is signed, time-bounded, and logged.
- The agent cannot trigger it.
- Use only for a documented emergency; review after the mission.
- It does not bypass scope; it may relax a specific non-scope limit.

## End of mission

1. Verify the report action outcomes (`Executed`, `Compensated`, `Simulated`,
   `Suspended`, `Denied`, `Compensation-Failed`) and evidence statuses/references
   separately; treat `Simulated` and `Compensation-Failed` as non-success.
2. Confirm no secrets in the report.
3. Archive the session directory with restricted permissions.
4. Record the final budget, detection score, and any suspension reasons.

## Troubleshooting

| Symptom | Action |
|---|---|
| `mandate_invalid` | Check signature, expiry, policy hash, key permissions (`pentx mandate status`) |
| `awaiting_mandate` | Run `pentx mandate init && pentx mandate create --interactive`, or pass `--mandate PATH` |
| `scope_denied` | Check root mode, CNAME/CDN, exclusions, DNS pinning; propose an extension with operator approval |
| `budget_exceeded` | Wait for cooldown or re-plan; propose a bounded adjustment, do not raise limits silently |
| `branch_suspended` (80%) | Review remaining budget/detection score, then resume the affected branch explicitly |
| `circuit_open` | Wait for the cooldown and re-plan; do not retry blindly |
| `half_open` | One recovery probe is allowed; wait for its result before another request |
| `stopped` (100%) | Branch is stopped; use a new mandate or explicit budget reset, not resume |
| `integrity_error` | Stop; inspect the first bad journal/ledger entry; restore |
| 401 from API | Run `pentx auth init`; check `~/.pentx/token` permissions |
| `compensation_failed` | Notify operator; do not continue destructive actions; review the `Compensation-Failed` branch suspension |
| `signed_window_missing` / `signed_window_invalid` | Do not retry or override; issue a valid bounded window after review, or keep the destructive action disabled |
| `Compensation-Failed` outcome | Treat as failure even if the underlying action ran; verify restoration, notify the operator, and resume only after a fresh gate |
| `Simulated` outcome | No destructive execution occurred (for example missing ephemeral signal); do not report it as completed |
