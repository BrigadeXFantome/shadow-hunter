# D3c Dedicated Legacy Coverage Report

Status: D3c dedicated coverage job/report merged via PR #75 (`ba699e2`); D3d
is merged via PR #76 (`3414ded`), the four D3b defects are fixed by PR #77,
#79, #80, and #81, and PR #78 adds opt-in quasi-real loopback validation
(`scripts/quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`,
disabled by default, internal loopback guard, redacted JSON report;
`--loopback-only` remains the separate `pentx.py` network-isolation mode from
PR #77). First D3c progressive reintegration (pending review):
`lib/owscan_wrapper.py` is removed from the main `scripts/pyproject.toml`
`omit` list with direct contract tests, while the existing core `>= 85%` and
safety `>= 90%` thresholds remain unchanged and the other excluded modules stay
excluded.

Date: 2026-12-27 (updated 2026-12-28).

## Dedicated job and report

The `coverage-legacy` job in `.github/workflows/tests.yml` runs on Python
3.11–3.14. It installs `requirements-dev.txt` and runs the full hermetic test
suite with `scripts/coverage-legacy.toml`, which removes only the legacy `omit`
list while keeping the same `exclude_lines` as `pyproject.toml`. The job then
exports the seven-module JSON report and runs `scripts/check_legacy_coverage.py`,
which prints and writes a Markdown table and fails closed when any floor or
required module is missing.

Floors enforced by the dedicated job:

| Scope | Floor |
|---|---:|
| Six legacy wrappers aggregate (`phase_recon`, `phase_scan`, `phase_vuln`, `phase_exploit`, `owscan_wrapper`, `tool_manager`) | >= 70% |
| Each legacy wrapper module individually | >= 60% |
| `pentx_common.py` separate report | >= 75% |

The existing `quality` job remains unchanged: core coverage is gated at
`>= 85%` and safety-module coverage at `>= 90%`. The job matrix for normal tests
and legacy coverage both cover Python 3.11–3.14. The existing
`test_production_code_has_no_shell_true` security test remains part of the full
suite and runs in every matrix entry.

## Local validation

Validation on Termux with Python 3.14.4 and coverage 7.18.0 on 2026-12-28:

- Dedicated legacy coverage run: **1363 tests OK** in 208.126 s.
- `scripts/tests/test_legacy_coverage.py`: **10 tests OK** (floor boundaries,
  separate `pentx_common.py` floor, failure exit codes, missing/malformed data,
  workflow matrix/config contract, reduced core `omit` list, and unchanged
  core/safety thresholds).
- `scripts/tests/test_owscan_wrapper.py`: **4 tests OK** (availability,
  unexpected subprocess failure, parser, remediation/CVSS mappings).
- Core coverage (existing `pyproject.toml` denominator plus
  `owscan_wrapper.py`): **87.7%** (34918 statements, 4288 missed; `>= 85%`).
- Safety-module coverage: **93.4%** (`>= 90%`).
- `test_security_hygiene.py`: production `shell=True` check passes.
- `ruff check lib tests`, `mypy lib` (73 files), `bandit -q -r lib -lll -c
  pyproject.toml`, `compileall`, and `benchmark_planner.py` pass (planner saved
  2 actions).

Dedicated report from the local run:

| Scope | Covered | Statements | Coverage | Floor | Status |
|---|---:|---:|---:|---:|---|
| `lib/phase_recon.py` | 306 | 366 | 83.6% | >= 60% | PASS |
| `lib/phase_scan.py` | 336 | 379 | 88.7% | >= 60% | PASS |
| `lib/phase_vuln.py` | 330 | 432 | 76.4% | >= 60% | PASS |
| `lib/phase_exploit.py` | 218 | 275 | 79.3% | >= 60% | PASS |
| `lib/owscan_wrapper.py` | 91 | 91 | 100.0% | >= 60% | PASS |
| `lib/tool_manager.py` | 126 | 131 | 96.2% | >= 60% | PASS |
| Six legacy wrappers aggregate | 1407 | 1674 | 84.1% | >= 70% | PASS |
| `lib/pentx_common.py` (separate report) | 807 | 998 | 80.9% | >= 75% | PASS |

## Progressive reintegration

The first module, `lib/owscan_wrapper.py`, is removed from the main
`scripts/pyproject.toml` `omit` list and now measures 91/91 statements
(100.0%) in the default core run, with direct contract tests added in
`scripts/tests/test_owscan_wrapper.py`. The dedicated `coverage-legacy` report
still measures all six legacy wrappers, including this module. The remaining
modules (`phase_recon.py`, `phase_scan.py`, `phase_vuln.py`,
`phase_exploit.py`, `tool_manager.py`) stay excluded pending separate
reviewable changes; `pentx_common.py` remains separate until its direct
contract tests pass. Core `>= 85%` and safety `>= 90%` must not be lowered.

D3d real/soak validation is merged via PR #76 (`3414ded`; 17 D3d tests, 1330
tests OK at merge) with the opt-in loopback lab, smoke, simulated 4-hour soak,
and manual authorized-target runbook in
[`d3d-validation-runbook.md`](d3d-validation-runbook.md). The four
pre-existing production defects recorded in the D3b baseline are fixed by PR
#77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`), and PR #81
(`b865414`); D3b and D3d are closed, and D3c progressive reintegration
continues with the remaining excluded modules. `main` is at `320cbc2` (updated
2026-12-28).

## Related documents

- [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md)
- [`d3b-coverage-baseline.md`](d3b-coverage-baseline.md)
- [`testing.md`](testing.md), [`release.md`](release.md)
- [`plan/status.md`](../plan/status.md), [`plan/backlog.md`](../plan/backlog.md)
