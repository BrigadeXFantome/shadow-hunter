# D3d Validation Runbook

Status: D3d merged via PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at
merge) and closed. It is built on the merged D3a contract, D3b hermetic
harness, and D3c dedicated legacy coverage gate. D3b's four pre-existing
defects are fixed by PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`),
and PR #81 (`b865414`); PR #78 (`4ef177e`) adds the separate opt-in quasi-real
loopback runner. D3b and D3d are closed, and D3c is closed with all seven legacy
modules reintegrated (`owscan_wrapper.py` merged via PR #83 `0a31a83`,
`tool_manager.py` merged via PR #84 `61b8834`, `pentx_common.py` merged via PR
#85 `32f3015`, `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py`
merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`,
final `phase_vuln.py` merged via PR #89 `5f1df3d`). This runbook
covers the opt-in loopback lab smoke run,
the 4-hour manual/nightly soak, the manual authorized live-target procedure,
and the related quasi-real/network opt-ins. Automated validation never
contacts an external target (updated 2026-12-30).

## Safety boundary

- The D3d runner is **disabled by default**. It requires an explicit `--opt-in`
  flag or the exact environment value `PENTX_D3D_OPT_IN=1`. Without opt-in it
  exits with code `2` and creates no report or workspace.
- Automated real validation is restricted to the loopback lab server bound on
  `127.0.0.1` and addressed as `http://localhost:<ephemeral-port>`. A loopback
  network guard fails the run on any non-loopback DNS lookup or connection
  attempt.
- The runner always builds a real signed mandate, active `localhost` scope,
  safe-mode `RiskGate`, and `RunContext`. It authorizes `SCAN`, proves that an
  external URL is denied, and refuses Tier 3 actions.
- There is no target, duration, or safety-disable flag. The only opt-in switch
  enables the lab; it does not weaken scope, mandate, gate, redaction, or
  cleanup checks. New code does not use `shell=True` or spawn subprocesses.
- The full 4-hour soak is manual or nightly only and is never a required
  pull-request check. Normal CI runs the hermetic unit tests only.

## Profiles and bounds

| Profile | Duration | Cycle interval | Hard timeout | Checkpoint interval | Workspace cap | Memory-growth cap |
|---|---:|---:|---:|---:|---:|---:|
| `smoke` (default) | 2 s | 0.25 s | 30 s | 1 s | 2 MiB | 64 MiB |
| `soak` | 14,400 s (4 h) | 60 s | 15,000 s | 300 s | 16 MiB | 128 MiB |

Shared bounds: request timeout 2 s, at most 2 attempts per request, and retry
backoff capped at 0.05 s even when a fixture returns a large `Retry-After`
header. The fixture set cycles through `ok`, `403`, `429`, `503`, `rate_limit`
(429 with `Retry-After`), and `reset` (abrupt connection close). Every timed
profile first completes a full sweep so all six scenarios are exercised.
`403` and `ok` are not retried; `429`, `503`, `rate_limit`, and `reset` are
retried at most once, then observed as bounded exhaustion. The soak can also be
simulated deterministically with a fake monotonic clock in tests.

## Commands

Run from `agent/skills/pentx/scripts` with the project virtual environment:

```bash
# Disabled by default: prints guidance and exits 2 without creating files.
python d3d_validation.py

# Short bounded smoke run using the default smoke profile.
python d3d_validation.py --opt-in
# Equivalent explicit environment opt-in:
PENTX_D3D_OPT_IN=1 python d3d_validation.py

# Explicit report location (default: output/d3d-validation/d3d-<profile>-report.json)
python d3d_validation.py --opt-in --profile smoke \
  --report output/d3d-validation/d3d-smoke-report.json

# Explicitly retain the temporary workspace instead of removing it.
python d3d_validation.py --opt-in --keep-artifacts output/d3d-smoke-artifacts

# Full 4-hour soak (manual or nightly; never a PR gate).
python d3d_validation.py --opt-in --profile soak \
  --report output/d3d-validation/d3d-soak-report.json
```

Without `--keep-artifacts`, the temporary workspace is removed and verified
absent. `--keep-artifacts DIR` must name an absent or empty directory outside
the report path; artifacts are moved there and retention is recorded in the
report. By default no artifacts remain after either profile.

Exit codes: `0` when the final report status is `pass`, `1` when a validation
run produces a persisted `fail` report (bound, timeout, gate, retry, cleanup,
or leak failure), and `2` for missing opt-in or usage/precondition errors.

## Report, checkpoints, and redaction

The atomic machine-readable JSON report uses `schema_version: "1.0"` and
`kind: "d3d_validation"`. It records:

- profile, status (`running`, then final `pass` or `fail`), opt-in source,
  timestamps, loopback target, and duration/timeout bounds;
- scenarios observed and server hits for `ok`, `403`, `429`, `503`,
  `rate_limit`, and `reset`, total attempts, retries, maximum attempts, and
  maximum backoff, plus an unbounded-retry flag;
- periodic checkpoints (`sequence`, `elapsed_seconds`, cycles, scenario
  executions, workspace bytes, memory growth, `running` status), with the
  checkpoint count in metrics;
- loopback-only and gate/scope enforcement summary (safe mode, maximum tier,
  policy hash, mandate id, scope allows loopback and denies external);
- workspace bytes and peak bytes, memory baseline/current/peak and peak growth,
  cycles, requests, and scenario executions;
- cleanup and leak fields: temporary workspace removal, explicit artifact
  retention, server stop, `/proc/self/fd` counts/delta where available, and
  overall cleanup status;
- redacted error strings.

Reports and logs are redacted through `findings_schema` before being written,
including on failure. Checkpoints persist the in-progress report atomically; a
run interrupted mid-soak leaves the latest `running` report for diagnosis.
Workspace growth, memory growth, timeout breach, gate/scope denial, network
guard violation, unbounded retry, missing scenario, and cleanup/leak failure all
force status `fail`.

## Nightly/manual workflow

`.github/workflows/d3d-soak.yml` runs only on an explicit nightly `schedule` or
`workflow_dispatch`, never on `push` or `pull_request`. It checks out the repo,
sets up Python, runs
`python d3d_validation.py --opt-in --profile soak --report output/d3d-validation/d3d-soak-report.json`,
has a 290-minute job timeout, and uploads that JSON report artifact even on
failure. It has read-only contents permission and no external target
configuration.

## Related opt-ins: quasi-real validation and `--loopback-only`

Two additional opt-ins are separate from the D3d runner and do not replace the
manual procedure below:

- **Quasi-real loopback validation (PR #78):**
  `python scripts/quasi_real_validation.py --opt-in` (or
  `PENTX_QUASI_REAL_OPT_IN=1 python scripts/quasi_real_validation.py`) runs
  against its own local loopback lab only. It is disabled by default, enforces
  an internal loopback guard, writes a redacted JSON report (for example with
  `--report`), and never targets an external host. It does not accept
  `--loopback-only`. D3d itself remains disabled without `--opt-in` or
  `PENTX_D3D_OPT_IN=1`.
- **`pentx.py` network isolation (PR #77):** `--offline` blocks all network
  access, including loopback, and all subprocess execution. `--loopback-only`
  permits Python networking only to literal loopback hosts (`localhost`,
  `127.0.0.0/8`, `::1`), blocks external DNS/connections/redirects, and blocks
  all subprocesses. The flags are mutually exclusive, opt-in, process-wide for
  the CLI run, and restored on exit; they do not authorize any live target.

## Manual authorized live-target procedure

The automated D3d runner and quasi-real runner are loopback-only; live targets
are strictly manual and never run in CI or the nightly soak. Any live target
requires explicit written authorization; the operator follows the normal Pentx
mission flow:

1. **Written authorization and scope:** obtain and archive explicit written
   authorization from the target owner covering the in-scope assets, actions,
   and time window before any traffic. Do not use the lab opt-in flag as
   authorization; it has no target option.
2. **Signed mandate and active scope:** create a real mission mandate signed
   with a non-fixture HMAC key, containing only the authorized active scope
   roots, a bounded tier limit (default safe mode and max tier 2), a bounded
   request budget, and a short TTL. Verify the scope context accepts the target
   and denies external assets before starting.
3. **Operator-chosen bounds and safe mode:** define duration/window, request
   rate, concurrency, and stop conditions; run with default safe mode enabled.
   Least-invasive actions come first. Record the approval ledger and gate audit
   paths inside the mission directory.
4. **Human approval for exploit actions:** active exploitation or higher-risk
   validation requires explicit human approval through the normal `RiskGate`
   approval path. Tier 3 actions are permitted only through the
   normal signed-window and two-signal workflow (two independent approval
   signals plus ephemeral attestation); they are never enabled by a lab flag
   and never part of automated validation.
5. **Abort and evidence handling:** stop immediately on scope/mandate denial,
   unexpected out-of-scope discovery, budget/tier refusal, target instability,
   or operator abort criteria. Keep findings, evidence, logs, and reports
   redacted and secret-free; do not commit target data or credentials.
6. **Cleanup and review:** terminate local listeners/tools, verify temporary
   workspaces are removed or explicitly retained, review the approval/audit
   ledger, and produce a redacted report for the authorization record.

If any step fails closed, stop rather than bypassing the gate or broadening the
scope. Any security defect found during validation is fixed in a separate
commit/PR with a regression test.

## Automated test coverage

`tests/test_d3d_validation.py` covers default-disabled opt-in behavior,
environment opt-in, real bounded smoke execution with cleanup, real gate/scope
contexts, bounded retry and `Retry-After` capping, loopback network guard
denial, workspace/memory/timeout bound failures, explicit retention, redacted
failure reports, full four-hour simulated soak duration and checkpoints, and
workflow/runbook contract checks. The soak profile is also driven end-to-end
with a deterministic fake clock in tests; actual wall-clock soak execution is
manual/nightly.
