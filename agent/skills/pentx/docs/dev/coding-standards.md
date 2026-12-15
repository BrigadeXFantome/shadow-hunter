# Coding standards

## Python

- Python 3.11+; prefer the standard library.
- Type hints on new public APIs; dataclasses/enums for structured data.
- No mutable global state; use explicit context/`ContextVar` where needed.
- Inject clocks, ID generators, and executors for tests.
- Use UTC ISO-8601 timestamps.
- Keep functions small and side effects explicit.

## Errors and validation

- Raise typed, actionable errors; no bare `except`.
- Fail closed on missing/invalid mandate, scope, budget, evidence, or integrity.
- Validate all external input (targets, headers, tool output, file paths).
- Do not silently coerce or repair security data.

## Subprocesses

- Never use `shell=True` in production paths.
- Pass arguments as a list; validate every user-controlled value.
- Set timeouts, output limits, and a controlled environment.
- Record command, version, target, and artifact reference.

## Files and storage

- Use `pathlib`.
- Atomic writes (temp file + fsync + rename) for critical state.
- File locks for single-writer journals/ledgers.
- `0600` for keys, tokens, evidence, and journals.
- Content-addressed evidence; hash before use.
- No secrets in logs, graph, snapshots, or reports.

## Logging

- Structured fields; no raw request bodies by default.
- Redact authorization, cookies, tokens, passwords, private keys.
- Log decisions and reasons, not secret values.
- Never log the mandate key or API token.

## Concurrency

- Budget/ledger operations are atomic and idempotent.
- Avoid holding locks during network/tool calls.
- Test concurrent reservations and WAL appends.

## Performance

- Avoid NetworkX on the critical path.
- Bound caches and invalidate on policy/scope/graph changes.
- Measure before/after for graph, planner, and gate changes.
- Keep the `degraded` path safe and visible.

## Compatibility

- Do not break existing CLI behavior without a migration note.
- Deprecate with a warning and a removal sprint.
- No silent behavior change for security controls; document it in an ADR.
