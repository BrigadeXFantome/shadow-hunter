# Runbook — mission

## Before starting

1. Confirm written authorization for the target and scope.
2. Create/verify the mandate key and token:
   - `pentx mandate init` (planned)
   - `pentx auth init`
3. Create a mandate with explicit scope roots, tier limits, budget, and expiry.
4. Verify the target is in scope and not excluded (metadata/link-local/loopback).
5. Start the approval API only on loopback if external approval is needed.

## Start

```bash
python3 pentx.py https://target.example.test --mandate ~/.pentx/mandate.json
```

Expected states:

- `awaiting_mandate` — missing/invalid mandate.
- `active` — gate allows.
- `suspended` — branch-level safety condition.
- `read_only` — integrity error.

## During the mission

- Watch budget remaining, detection score, and branch state.
- Co-Pilot suspends on scope extension, tier increase, 80% budget, destructive
  batch, or policy/mandate change.
- Only the affected branch suspends.
- Do not approve a destructive batch without reading the blast radius and
  compensation plan.

## Approval

- Interactive: follow the CLI prompt.
- External: use the authenticated API/CLI (see
  [`runbook-approval-api.md`](runbook-approval-api.md)).
- Deny/revoke stops the relevant branch immediately.
- Approvals expire and are single-use.

## Pause/resume/abort

- Pause: operator command (mission state `paused`).
- Resume: re-verify mandate/scope/policy, then resume.
- Abort: stop branches, flush journal, write a final status, preserve evidence.
- Never delete the journal/ledger to "fix" a state.

## Break-glass

- Break-glass is signed, time-bounded, and logged.
- The agent cannot trigger it.
- Use only for a documented emergency; review after the mission.
- It does not bypass scope; it may relax a specific non-scope limit.

## End of mission

1. Verify the report statuses and evidence references.
2. Confirm no secrets in the report.
3. Archive the session directory with restricted permissions.
4. Record the final budget, detection score, and any suspension reasons.

## Troubleshooting

| Symptom | Action |
|---|---|
| `mandate_invalid` | Check signature, expiry, policy hash, key permissions |
| `scope_denied` | Check root mode, CNAME/CDN, exclusions, DNS pinning |
| `budget_exceeded` | Wait for cooldown or re-plan; do not raise limits silently |
| `integrity_error` | Stop; inspect the first bad journal/ledger entry; restore |
| 401 from API | Run `pentx auth init`; check `~/.pentx/token` permissions |
| `compensation_failed` | Notify operator; do not continue destructive actions |
