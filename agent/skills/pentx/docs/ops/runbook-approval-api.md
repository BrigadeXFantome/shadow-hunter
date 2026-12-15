# Runbook — approval API

## Security model

- Loopback only (`127.0.0.1`, `localhost`, `::1`).
- Token required for approval reads/mutations.
- Token path: `~/.pentx/token`, permissions `0600`.
- Never put the token in an environment variable, URL, or log.
- Constant-time comparison.

## Initialize the token

```bash
pentx auth init
```

If the token is missing, the CLI must print this exact command. Do not start the
server without it.

## Start the server

```bash
python3 approval_server.py \
  --ledger output/sessions/<session-id>/mission/approvals.jsonl
```

The server should refuse to bind to a non-loopback address.

## Client usage

```bash
python3 approval_cli.py list
python3 approval_cli.py get <approval-id>
python3 approval_cli.py confirm <approval-id>
python3 approval_cli.py approve <approval-id>
python3 approval_cli.py deny <approval-id>
python3 approval_cli.py revoke <approval-id>
```

All client calls use the local token.

## Endpoints (planned)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/v1/health` | optional | Liveness; no secrets |
| GET | `/v1/approvals` | yes | List approvals |
| GET | `/v1/approvals/{id}` | yes | Approval detail |
| POST | `/v1/approvals/{id}/decision` | yes | Approve/deny |
| POST | `/v1/approvals/{id}/revoke` | yes | Revoke |

## Rotation

1. Stop the server.
2. Run `pentx auth init --rotate`.
3. Restart the server and clients.
4. Old tokens are invalid; active sessions must re-authenticate.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 401 | Missing/invalid token | `pentx auth init`; check `0600` |
| 403 | Non-loopback bind/request | Bind loopback only |
| Approval denied | Expired/replayed/tampered | Create a new approval; inspect ledger |
| Server won't start | Token missing | Run `pentx auth init` |
| Token in logs | Bug | Redact, rotate token, open a security issue |

## Never

- Expose the API on `0.0.0.0` or a LAN interface.
- Share the token in chat, tickets, or shell history.
- Disable auth to "make it work".
