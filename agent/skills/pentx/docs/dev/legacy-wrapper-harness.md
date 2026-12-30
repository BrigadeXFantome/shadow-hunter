# Legacy Wrapper Harness Audit and Contract (D3a)

Status: D3a contract merged via PR #73 (`ad35433`); D3b hermetic harness and
coverage baseline merged via PR #74 (`239320e`); D3c dedicated coverage
job/report merged via PR #75 (`ba699e2`), with progressive reintegration in
separate reviewable changes; D3d opt-in loopback lab, smoke, 4-hour soak, and
manual authorized-target runbook merged via PR #76 (`3414ded`; 17 D3d tests,
1330 tests OK at merge; runbook in
[`d3d-validation-runbook.md`](d3d-validation-runbook.md)). First progressive
D3c module merged via PR #83 (`0a31a83`): `lib/owscan_wrapper.py` is removed
from the main coverage `omit` list with direct contract tests. Second
progressive D3c module merged via PR #84 (`61b8834`): `lib/tool_manager.py` is
removed from the main `omit` list using its existing direct hermetic tests.
Third progressive D3c module merged via PR #85 (`32f3015`):
`lib/pentx_common.py` is removed from the main `omit` list using its existing
direct and indirect tests. Fourth progressive D3c module merged via PR #86
(`03f2fd7`): `lib/phase_scan.py` is removed from the main `omit` list using its
existing direct and indirect tests. Fifth progressive D3c module merged via
PR #87 (`7485490`): `lib/phase_recon.py` is removed from the main `omit` list
using its existing direct and indirect tests. Sixth progressive D3c module
merged via PR #88 (`f3bdc93`): `lib/phase_exploit.py` is removed from the main
`omit` list using its existing direct and indirect tests. Seventh and final
progressive D3c module merged via PR #89 (`5f1df3d`): `lib/phase_vuln.py` is
removed from the main `omit` list using its existing direct and indirect tests,
leaving no exclusions; D3c is closed. The
four D3b defects are fixed by PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80
(`78c80e8`), and PR #81 (`b865414`); PR #78 (`4ef177e`) adds opt-in quasi-real
loopback validation (`scripts/quasi_real_validation.py --opt-in` or
`PENTX_QUASI_REAL_OPT_IN=1`, internal loopback guard, redacted JSON report;
`--loopback-only` remains the separate `pentx.py` network-isolation mode from
PR #77). D3b and D3d are closed; D3c is closed with all seven legacy modules
reintegrated. Lots 1–3 are merged via PR #90 (`1ccf40d`), PR #91 (`3775e23`),
and PR #92 (`c349a54`); Option A is merged via PR #93 (`8bc510e`), which is
current `main` (updated 2026-12-30). D5 is docs-only in review (not merged).
This document defines the
audit, scope, and acceptance contract for D3. It does not change runtime
behavior, tests, or the coverage configuration.

Date: 2026-12-27 (updated 2026-12-30).

## Purpose and scope

D3 addresses risk R-12 in [`plan/risks.md`](../plan/risks.md): synthetic
benchmarks and targeted wrapper tests are not sufficient evidence for the legacy
phase and tool wrappers, nor for real/soak execution. D3 is split into four
reviewable lots so that contract, hermetic harness, coverage integration, and
real/soak validation cannot be conflated:

| Lot | Deliverable | State |
|---|---|---|
| D3a | Audit, contract, coverage floors, validation boundaries, and acceptance criteria | Merged via PR #73 (`ad35433`, docs-only) |
| D3b | Hermetic wrapper harness with fake binaries, loopback HTTP fixtures, and real gate/scope/run contexts | Merged via PR #74 (`239320e`); baseline in [`d3b-coverage-baseline.md`](d3b-coverage-baseline.md); four pre-existing defects fixed by PR #77, #79, #80, #81; closed |
| D3c | Dedicated coverage job/report with explicit floors, then progressive reintegration into the main denominator | Dedicated job/report merged via PR #75 (`ba699e2`; report in [`d3c-coverage-report.md`](d3c-coverage-report.md)); `owscan_wrapper.py` reintegrated via PR #83 (`0a31a83`), `tool_manager.py` merged via PR #84 (`61b8834`), `pentx_common.py` merged via PR #85 (`32f3015`), `phase_scan.py` merged via PR #86 (`03f2fd7`), `phase_recon.py` merged via PR #87 (`7485490`), `phase_exploit.py` merged via PR #88 (`f3bdc93`), final `phase_vuln.py` merged via PR #89 (`5f1df3d`); no excluded module remains |
| D3d | Opt-in loopback lab validation, smoke run, 4-hour soak runbook, and manual authorized-target runbook | Merged via PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge; runbook in [`d3d-validation-runbook.md`](d3d-validation-runbook.md)); closed |

D3a is complete when this contract is reviewed and linked from the testing,
release, plan, and changelog documents. No runtime code, test code, CI workflow,
or `pyproject.toml` coverage setting is changed in D3a.

## Accepted D3 direction

The operator-approved direction for D3 is:

1. All seven excluded modules are in scope, with separate treatment for
   `pentx_common.py` because it is shared infrastructure rather than only a
   legacy wrapper.
2. D3c adds a dedicated coverage job/report first with explicit floors, then
   progressively reintegrates modules into the main denominator. The core floor
   of `>= 85%` and the safety-module floor of `>= 90%` must never be lowered.
3. Automated real validation is limited to an explicit loopback lab. Live
   targets are manual only and require explicit operator authorization.
4. Narrow, deterministic test seams are accepted. Default production behavior
   and fail-closed controls must not change. Any security fix discovered by D3
   is isolated in its own commit/PR, separately from harness or coverage work.
5. Smoke validation is short and opt-in. The full 4-hour soak is manual or
   nightly, explicit opt-in, and never part of the default pull-request gate.

## Audit baseline

### Coverage perimeter at the D3a audit

At the D3a audit, [`scripts/pyproject.toml`](../../scripts/pyproject.toml)
excluded the following patterns from the core coverage denominator:

- `lib/phase_*.py` (four modules)
- `lib/owscan_wrapper.py`
- `lib/tool_manager.py`
- `lib/pentx_common.py`

Progressive reintegration (PR #83, PR #84, PR #85, PR #86, PR #87, PR #88,
and the pending `phase_vuln.py` change) has since left the `omit` list empty;
the audit table
below remains the historical D3a baseline. The excluded perimeter contains **4,853
lines** across seven files:

| Module | Lines | Entry points and responsibility | Safety/context behavior and side effects | Existing tests | Priority gaps |
|---|---:|---|---|---|---|
| `phase_recon.py` | 655 | `run`, DNS/WHOIS helpers, `enhanced_httpx_probes`, `cloud_metadata`, `historical_mining`, `api_discovery`, `extract_endpoints_from_js`, `parameter_mining`, `topology_mapping` | Authorizes `SCAN` and filters discovered assets with `RunContext.allows_host`; invokes subfinder, amass, nuclei, and httpx; uses DNS, raw TCP, and HTTP fallbacks; writes Phase 1 artifacts and findings | Command-construction checks in `test_security_hygiene.py`; mocked `api_discovery`/`cloud_metadata` actions in `test_technique_actions.py` | Complete phase run with fake binaries and loopback HTTP; DNS/TCP/HTTP fallback failures; out-of-scope quarantine; missing/partial tool output; evidence statuses and redaction |
| `phase_scan.py` | 751 | `run`, `nmap_scan`, `ffuf_scan`, `nikto_scan`, parsers, service/chains, credential exposure, backup/config discovery, internal enumeration, attack-surface graph | Authorizes `SCAN`; invokes nmap, ffuf, and nikto subprocesses; uses `port_scan`, `dir_brute`, and `http_request` fallbacks; writes Phase 2 artifacts | nmap/ffuf argument checks and secret redaction in `test_security_hygiene.py`; mocked nmap action in `test_technique_actions.py` | Full phase run with fake binaries; parser fixtures; fallback HTTP/TCP behavior; scope/mandate/safe-mode denial; raw-response/secret handling; findings correlation and chain generation |
| `phase_vuln.py` | 785 | `run` and per-check functions for SQLi, LFI, XSS, SSRF, headers, TLS, weak auth, auth bypass, privilege escalation, race, JWT, business logic, GraphQL/RPC, tokens, CSRF, chain validation, REA endpoints, and correlation | Authorizes `VALIDATE`; invokes sqlmap and raw/HTTP/TLS checks; writes Phase 3 findings and PoCs; safe mode is blocked by the run context | SQLi argument and weak-auth request checks in `test_security_hygiene.py`; safe-mode exit in `test_run_context.py` | Full run against loopback HTTP/TLS fixtures; check skip behavior; error/timeout paths; evidence-backed confirmation and downgrade behavior; secret-free PoCs; correlation tests |
| `phase_exploit.py` | 497 | `run`, `_gate_profile`, PoC recapture, SQLi exploit, auth check, banner verification, and post-exploitation/lateral/exfiltration/persistence/token/credential checks | Uses gate profiles for `PROBE`, `DATA_ACCESS`, `CRED_BRUTE`, and `EXPLOIT_OTHER`; honors safe mode plus human coverage; imports Phase 3 context; writes Phase 4 artifacts; defaults to non-destructive finding-based checks | Gate/profile/blocking tests in `test_phase_exploit_profile.py`; safe-mode exit in `test_run_context.py` | Full phase run with a real gate/run context; denied budget/tier/scope paths; human-authorization requirement; context snapshot import; fake sqlmap and loopback fallback; no Tier 3/destructive execution in tests |
| `owscan_wrapper.py` | 207 | `owscan_available`, `run_owscan`, `_parse_owscan_output`, remediation, CVSS mapping | Runs a local PHP script or executable via subprocess without shell; writes a log under the output directory; has no intrinsic `RunContext`, gate, or scope check, so callers must enforce them | Mocked command-construction check in `test_security_hygiene.py` | Availability/error/timeout paths; command failure and missing binary; parser fixtures; output path handling; integration boundary proving gate/scope checks cannot be bypassed |
| `tool_manager.py` | 215 | `have`, `run_cmd`, `onex_available`, `onex_install`, `install_missing`, `list_available_tools`, `check_pentx_tools`, `auto_install_missing`, `main` | Installation wrapper around local `onex`; invokes `sh` and `run_cmd` without a shell; mutates host tool availability when invoked for real; no mission gate/scope by design | No-shell/argument checks and mocked install/unknown-command tests in `test_security_hygiene.py` | Fake `onex`/`PATH` tests; timeout/return-code and binary-not-found behavior; `tools.dat` parsing; aggregate success/failure counts; no real installation in tests |
| `pentx_common.py` | 1,743 | Shared `FindingsStore`, evidence artifact/inventory/prune helpers, redaction, HTTP profile/observation/pacing, `http_request`/`_http_raw`, `port_scan`, `dir_brute`, tool lookup, `run_cmd`, and CLI | Shared by core and wrappers; stores content-addressed evidence, redacts findings, writes JSONL/files, performs HTTP/socket operations, and has no intrinsic per-request scope gate | Direct and indirect use across `test_common_store.py`, `test_evidence_integrity.py`, `test_graph_ingest.py`, `test_action_executor_adaptation.py`, and `test_storage_cli.py`, but at the D3a audit the module was outside coverage measurement | Separate direct measurement; HTTP/TCP helper contracts and timeouts; loopback `http_request`/`port_scan`/`dir_brute`; redaction and observation hooks; evidence inventory/prune failure paths; classification of shared-core versus legacy-adapter helpers |

Tests that touch the excluded modules are targeted and mostly mock one function
or command boundary. There is currently no end-to-end scenario that runs a full
phase with controlled fake binaries and a local HTTP fixture while preserving a
real `RunContext`, gate, and scope decision path.

### Current safety observations to test, not assume

- `ensure_context()` creates a standalone context when none is supplied and
  prints that the gate is not enforced; CLI mission wiring is responsible for
  passing the real gated context. The harness must always construct and pass a
  real context for safety scenarios and keep the standalone behavior separately
  documented rather than treating it as authorization.
- `phase_recon` filters discovered assets through `context.allows_host`; other
  phase checks and low-level helpers (`http_request`, `port_scan`, `dir_brute`)
  do not carry an intrinsic scope check. Tests must prove that the caller's
  phase/context boundary blocks denied targets and must not add a silent
  network path around it.
- `phase_exploit` uses gate profiles and safe-mode/human-authorization checks.
  Harness scenarios must exercise allow and deny paths with the real decision
  objects, including denial when gate/context is absent from an exploit path.
- `FindingsStore` confirmation, downgrade, evidence storage, and redaction are
  security-sensitive shared behavior. Full-phase tests must assert the resulting
  statuses and artifacts rather than only command construction.

### Coverage baseline rule

D3a does not claim baseline percentages. D3b produces the dedicated baseline
report for all seven modules in
[`d3b-coverage-baseline.md`](d3b-coverage-baseline.md) before D3c sets any
integration decision. The baseline is informational and does not alter the
existing core or safety thresholds: 1303 tests pass locally; the six legacy
wrappers aggregate 84.1% (minimum per-module 76.3%), `pentx_common.py` is
80.3%, and the seven-module total is 82.7%. At that baseline, `pyproject.toml`
remains unchanged.

## Harness contract (D3b)

### Modes

| Mode | Trigger | Network/tools | Required controls |
|---|---|---|---|
| Hermetic CI (default) | Normal unit/integration suite | No host security tools, no external DNS/network; only temporary fake executables and loopback (`127.0.0.1`/`::1`) HTTP fixtures | Isolated temp `PATH`, temp mission/output directories, deterministic clock/IDs, synthetic fixtures, real scope/gate contexts, failure on any unexpected external connection or tool lookup |
| Loopback lab (automated, opt-in) | Explicit manual command or dedicated opt-in job | Local installed tools or fixture services only against a loopback lab target; no external target | Explicit opt-in flag/environment, bounded timeout, temporary output directory, no destructive Tier 3 actions, redacted artifacts, cleanup report |
| Authorized live target (manual only) | Operator-run command using an explicit signed mandate and active authorized scope | Real target only when the operator supplies written authorization and target scope; never in CI or automatic nightly runs | Mandatory signed mandate and gate, least-invasive actions first, explicit human authorization for active/exploit steps, Tier 3 only through the normal signed-window/two-signal path, abort criteria, secret-free evidence and logs |
| Soak | Short smoke by opt-in command; full 4-hour run manual/nightly and opt-in | Loopback lab and simulated resistance only; no external target | Duration and resource bounds, simulated 403/429/503/rate-limit/reset responses, no unbounded retry, leak/cleanup checks, persisted machine-readable report; never a required PR check |

The automated harness must fail closed: if an unexpected tool binary, DNS
resolution, or non-loopback connection is attempted, the test fails rather than
silently succeeding. Fake tools are temporary executables outside the
repository and must not invoke real security tools or modify host state.

### Required scenarios

D3b must add deterministic tests covering at least:

- Full or bounded `run()` paths for `phase_recon`, `phase_scan`, `phase_vuln`,
  and `phase_exploit` with fake binaries/loopback fixtures and generated
  artifacts.
- Real `RunContext`/gate/scope behavior: allowed phase, scope denial, missing
  gate or safe-mode block, safe-mode authorized exception only where supported,
  and budget/tier denial for exploit paths.
- Wrapper boundaries for `owscan_wrapper` and `tool_manager`: unavailable
  binary/PHP, timeout, non-zero exit, parser fixtures, and no real installation.
- Direct `pentx_common` contracts: findings/evidence integrity and redaction,
  HTTP helper and loopback fallback behavior, timeout/error handling, and
  port/directory helpers; these are reviewed separately from phase wrappers.
- Parser fixtures with partial, malformed, missing, and prompt-injection-like
  tool output; no command or fixture may contain real credentials or target data.
- Coverage baseline report for each of the seven files without changing the main
  denominator.

### Test seams allowed

Seams are limited to deterministic dependency injection at existing boundaries:
command execution and tool lookup/PATH, HTTP transport or loopback base URL,
clock/IDs, output directories, and fixture data. Seams must be test-scoped or
explicitly injected parameters with unchanged production defaults. New
CLI/environment switches that disable scope, mandate, gate, redaction, or other
safety checks are prohibited. If code must be refactored to expose a seam, the
refactor must preserve behavior and pass the existing safety tests first.

Any security defect found while building D3b is fixed in a separate
commit/PR with a regression test that fails before the fix. Harness, test-seam,
coverage, and security-fix changes are not mixed in one commit/PR. The four
defects found in D3b were fixed in PR #77 (`4a93593`), PR #79 (`3a41b15`),
PR #80 (`78c80e8`), and PR #81 (`b865414`), closing D3b.

## Coverage contract (D3c)

1. First add a dedicated coverage job/report for the excluded perimeter, with
   the main core coverage denominator unchanged.
2. Enforce explicit dedicated floors:
   - the six legacy wrapper modules (`phase_recon.py`, `phase_scan.py`,
     `phase_vuln.py`, `phase_exploit.py`, `owscan_wrapper.py`,
     `tool_manager.py`) must reach **at least 70% aggregate** coverage, with each
     module reported individually and at least **60% per module**;
   - `pentx_common.py` is measured and gated in a **separate report with at
     least 75% coverage**, because it is shared core infrastructure.
3. After both floors hold in CI, progressively remove modules from the main
   coverage exclusions, starting with the isolated wrappers and `pentx_common.py`
   only after its direct contract tests pass; phase modules rejoin only after
   their full-path harness tests and dedicated floor hold. Each removal is a
   separate reviewable change.
4. After every removal, the full suite must keep core coverage `>= 85%` and
   safety modules `>= 90%`. Thresholds must not be lowered, and a module is
   re-excluded only through explicit review if a newly measured path cannot be
   tested safely.
5. Coverage is a floor, not a replacement for invariant tests: command
   construction alone cannot satisfy a full-phase acceptance criterion.

D3c implements the first stage as the `coverage-legacy` job in
`.github/workflows/tests.yml`, running on Python 3.11–3.14 with
`scripts/coverage-legacy.toml` and `scripts/check_legacy_coverage.py`. It
measures the seven excluded modules: the six legacy wrappers are reported
individually and in aggregate, and `pentx_common.py` is gated separately. The
existing core `>= 85%` and safety `>= 90%` checks remain unchanged, and the full
suite continues to include the production `shell=True` guard. See
[`d3c-coverage-report.md`](d3c-coverage-report.md).

The first progressive reintegration step, merged via PR #83 (`0a31a83`),
removes `lib/owscan_wrapper.py` from the main `pyproject.toml` `omit` list and
adds direct contract tests in `scripts/tests/test_owscan_wrapper.py` (91/91
statements, 100.0%). The second step, merged via PR #84 (`61b8834`), removes
`lib/tool_manager.py` from the main `omit` list using its existing direct
`ToolManagerHermeticTests` (4 tests) and security hygiene checks (126/131
statements, 96.2%); core coverage is 87.8% (`>= 85%`) and safety coverage 93.4%
(`>= 90%`). The third step merged via PR #85 (`32f3015`) removes
`lib/pentx_common.py` from the main `omit` list using its existing direct and
indirect tests (807/998 statements, 80.9%). The fourth step merged via PR #86
(`03f2fd7`) removes `lib/phase_scan.py` from the main `omit` list using its
existing direct and indirect tests (336/379 statements, 88.7%); core coverage
was 87.6% (36426 statements, 4527 missed; `>= 85%`) and safety coverage 93.4%
(11388 statements, 746 missed; `>= 90%`). The fifth step merged via PR #87
(`7485490`) removes `lib/phase_recon.py` from the main `omit` list using its
existing direct and indirect tests (306/366 statements, 83.6%). The sixth step
merged via PR #88 (`f3bdc93`) removes `lib/phase_exploit.py` from the main
`omit` list using its existing direct and indirect tests (218/275 statements,
79.3%). The seventh and final step, merged via PR #89 (`5f1df3d`), removes
`lib/phase_vuln.py` from the main `omit` list using its existing direct and
indirect tests (330/432 statements, 76.4%); core coverage is 87.3% (37499
statements, 4746 missed; `>= 85%`) and safety coverage 93.4% (11388 statements,
746 missed; `>= 90%`). The dedicated legacy report still measures all six
wrappers (84.1% aggregate) and separately gates `pentx_common.py` (80.9%,
`>= 75%`). No legacy module remains excluded.

Exact job names and coverage command flags are implementation details of D3c,
not D3a.

## Test, soak, and live-validation acceptance (D3d)

- A short smoke mode is opt-in and finishes within a bounded command timeout;
  it writes a machine-readable pass/fail summary and removes temporary
  workspaces unless artifact retention is explicitly requested.
- The full soak runs for **4 hours** with accelerated/cyclic simulated
  resistance, checks bounded memory/log growth and cleanup, records periodic
  checkpoints, and is run manually or on an explicit nightly schedule. It must
  not run on normal pull requests.
- Loopback lab validation uses the same harness contracts and real gate/scope
  contexts; it must not require or contact external targets.
- The authorized-target runbook requires an explicit signed mandate, active
  scope, written authorization, operator-chosen bounds, default safe mode,
  human approval for exploit actions, and Tier 3 only through the normal
  signed-window/two-signal workflow. Results and reports are redacted.

## Acceptance checklist

- [x] D3a: this audit/contract exists and is linked from testing, release, plan,
      and changelog documents; no runtime, test, CI, or coverage-setting change.
- [x] D3a: the seven modules, line baseline, existing tests, safety boundaries,
      and gaps are documented.
- [x] D3b: hermetic harness exists with fake binaries, loopback fixtures, real
      gate/scope/run contexts, parser/error/timeout tests, and a baseline
      report; no threshold change.
- [x] D3c (dedicated job/report): the `coverage-legacy` job enforces the
      explicit `>= 70%` aggregate and `>= 60%` per-module legacy floors plus the
      separate `>= 75%` `pentx_common.py` floor on Python 3.11–3.14, with core
      `>= 85%` and safety `>= 90%` unchanged and no threshold lowering.
- [x] D3c (progressive reintegration): each module is removed from the main
      `pyproject.toml` exclusions in a separate reviewable change only with
      core `>= 85%` and safety `>= 90%` preserved (`pentx_common.py` separately
      after its direct contract tests). First module `owscan_wrapper.py`
      reintegrated via PR #83 (`0a31a83`) with direct tests and no threshold
      change; second module `tool_manager.py` merged via PR #84 (`61b8834`)
      with existing direct hermetic tests and no threshold change; third module
      `pentx_common.py` merged via PR #85 (`32f3015`) with existing direct and
      indirect tests and no threshold change; fourth module `phase_scan.py`
      merged via PR #86 (`03f2fd7`) with existing direct and indirect tests and
      no threshold change; fifth module `phase_recon.py` merged via PR #87
      (`7485490`) with existing direct and indirect tests and no threshold
      change; sixth module `phase_exploit.py` merged via PR #88 (`f3bdc93`)
      with existing direct and indirect tests and no threshold change; seventh
      and final module `phase_vuln.py` merged via PR #89 (`5f1df3d`) with existing
      direct and indirect tests and no threshold change; `omit` is empty.
- [x] D3d: opt-in loopback lab, short smoke, 4-hour manual/nightly soak, and
      explicit-authorization manual runbook are documented and tested where
      automated; no external target in CI. Merged via PR #76 (`3414ded`; 17
      D3d tests, 1330 tests OK at merge); D3d is closed; see
      [`d3d-validation-runbook.md`](d3d-validation-runbook.md).
- [x] Security fixes discovered during D3 are isolated in their own commit/PR
      with regression tests: D3b defects fixed by PR #77 (`4a93593`), PR #79
      (`3a41b15`), PR #80 (`78c80e8`), and PR #81 (`b865414`). PR #78
      (`4ef177e`) adds the separate opt-in quasi-real loopback validation
      (`quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`,
      internal loopback guard, redacted JSON report; `--loopback-only` is the
      distinct `pentx.py` network-isolation mode from PR #77).
- [x] Documentation consistency and link checks pass.

## Related documents

- [`testing.md`](testing.md) and [`release.md`](release.md)
- [`plan/status.md`](../plan/status.md), [`plan/backlog.md`](../plan/backlog.md),
  [`plan/acceptance-criteria.md`](../plan/acceptance-criteria.md), and
  [`plan/risks.md`](../plan/risks.md)
- [`CHANGELOG.md`](../../CHANGELOG.md)
