# D3c Dedicated Legacy Coverage Report

Status: D3c dedicated coverage job/report merged via PR #75 (`ba699e2`); D3d
is merged via PR #76 (`3414ded`), the four D3b defects are fixed by PR #77,
#79, #80, and #81, and PR #78 adds opt-in quasi-real loopback validation
(`scripts/quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`,
disabled by default, internal loopback guard, redacted JSON report;
`--loopback-only` remains the separate `pentx.py` network-isolation mode from
PR #77). First D3c progressive reintegration merged via PR #83 (`0a31a83`):
`lib/owscan_wrapper.py` is removed from the main `scripts/pyproject.toml`
`omit` list with direct contract tests. Second progressive reintegration merged
via PR #84 (`61b8834`): `lib/tool_manager.py` is removed from the main `omit`
list using its existing direct hermetic tests. Third progressive reintegration
merged via PR #85 (`32f3015`): `lib/pentx_common.py` is removed from the main
`omit` list using its existing direct and indirect tests. Fourth progressive
reintegration merged via PR #86 (`03f2fd7`): `lib/phase_scan.py` is removed
from the main `omit` list using its existing direct and indirect tests. Fifth
progressive reintegration merged via PR #87 (`7485490`): `lib/phase_recon.py`
is removed from the main `omit` list using its existing direct and indirect
tests. Sixth progressive reintegration merged via PR #88 (`f3bdc93`):
`lib/phase_exploit.py` is removed from the main `omit` list using its existing
direct and indirect tests. Seventh and final progressive reintegration merged
via PR #89 (`5f1df3d`): `lib/phase_vuln.py` is removed from the main `omit`
list using its existing direct and indirect tests, leaving no exclusions. D3c
progressive reintegration is complete. The existing core `>= 85%` and safety
`>= 90%` thresholds remain unchanged.

Date: 2026-12-27 (updated 2026-12-30).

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

- Dedicated legacy coverage run: **1363 tests OK**.
- `scripts/tests/test_legacy_coverage.py`: **10 tests OK** (floor boundaries,
  separate `pentx_common.py` floor, failure exit codes, missing/malformed data,
  workflow matrix/config contract, reduced core `omit` list, and unchanged
  core/safety thresholds).
- Existing direct and indirect `phase_exploit` tests (`test_hermetic_phases.py`,
  `test_phase_exploit_profile.py`, `test_security_hygiene.py`, and callers)
  pass in the full suite.
- Existing direct and indirect `phase_vuln` tests (`test_hermetic_phases.py`,
  `test_security_hygiene.py`, and callers) pass in the full suite.
- Core coverage (existing `pyproject.toml` denominator plus all seven legacy
  modules, with `omit = []`): **87.3%** (37499 statements, 4746 missed;
  `>= 85%`).
- `lib/phase_recon.py` in the default core run: **306/366 (83.6%)**.
- `lib/phase_vuln.py` in the default core run: **330/432 (76.4%)**.
- `lib/phase_exploit.py` in the default core run: **218/275 (79.3%)**.
- `lib/phase_scan.py` in the default core run: **336/379 (88.7%)**.
- `lib/tool_manager.py` in the default core run: **126/131 (96.2%)**.
- `lib/pentx_common.py` in the default core run: **807/998 (80.9%)**.
- Safety-module coverage: **93.4%** (`>= 90%`; 11388 statements, 746 missed).
- `test_security_hygiene.py`: production `shell=True` check passes.
- `ruff check lib tests`, `mypy lib` (73 files), `bandit -q -r lib -lll -c
  pyproject.toml`, `compileall`, `test_docs_consistency.py` (7 tests), and
  `pip-audit` (runtime and dev requirements, no known vulnerabilities) pass;
  `benchmark_planner.py` passes (planner saved 2 actions).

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

The first module, `lib/owscan_wrapper.py`, was merged in PR #83 (`0a31a83`); it
is removed from the main `scripts/pyproject.toml` `omit` list and measures
91/91 statements (100.0%) in the default core run, with direct contract tests
added in `scripts/tests/test_owscan_wrapper.py`. The second module,
`lib/tool_manager.py`, was merged in PR #84 (`61b8834`); it is removed from
`omit` and measures 126/131 statements (96.2%) in the default core run using
its existing direct `ToolManagerHermeticTests` and security hygiene checks.
The third module, `lib/pentx_common.py`, was merged via PR #85 (`32f3015`) and
measures 807/998 statements (80.9%) in the default core run using existing
direct and indirect tests (`test_hermetic_common.py`, `test_common_store.py`,
`test_security_hygiene.py`, `test_network_policy.py`, and callers). The fourth
module, `lib/phase_scan.py`, was merged via PR #86 (`03f2fd7`) and measures
336/379 statements (88.7%) in the default core run using existing direct and
indirect tests (`test_hermetic_phases.py`, `test_security_hygiene.py`, and
callers). The fifth module, `lib/phase_recon.py`, was merged via PR #87
(`7485490`) and measures 306/366 statements (83.6%) in the default core run
using existing direct and indirect tests (`test_hermetic_phases.py`,
`test_security_hygiene.py`, and callers). The sixth module,
`lib/phase_exploit.py`, was merged via PR #88 (`f3bdc93`), removed from
`omit`, and measures 218/275 statements (79.3%) in the default core run using
existing direct and indirect tests (`test_hermetic_phases.py`,
`test_phase_exploit_profile.py`, `test_security_hygiene.py`, and callers). The
seventh and final module, `lib/phase_vuln.py`, was merged via PR #89
(`5f1df3d`) and removed from `omit` and measures 330/432 statements (76.4%) in the default core run using
existing direct and indirect tests (`test_hermetic_phases.py`,
`test_security_hygiene.py`, and callers). The dedicated `coverage-legacy`
report still measures all six legacy wrappers (84.1% aggregate, unchanged) and
separately gates `pentx_common.py` (80.9%, `>= 75%`). No legacy module remains
excluded; D3c progressive reintegration is complete. Core `>= 85%` and safety `>= 90%` must not be lowered.

D3d real/soak validation is merged via PR #76 (`3414ded`; 17 D3d tests, 1330
tests OK at merge) with the opt-in loopback lab, smoke, simulated 4-hour soak,
and manual authorized-target runbook in
[`d3d-validation-runbook.md`](d3d-validation-runbook.md). The four
pre-existing production defects recorded in the D3b baseline are fixed by PR
#77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`), and PR #81
(`b865414`); D3b and D3d are closed, and D3c is closed with all seven legacy
modules reintegrated. Lots 1–3 are merged via PR #90 (`1ccf40d`), PR #91
(`3775e23`), and PR #92 (`c349a54`); Option A is merged via PR #93 (`8bc510e`),
which is current `main` (updated 2026-12-30). D5 is docs-only in review (not
merged).

## Related documents

- [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md)
- [`d3b-coverage-baseline.md`](d3b-coverage-baseline.md)
- [`testing.md`](testing.md), [`release.md`](release.md)
- [`plan/status.md`](../plan/status.md), [`plan/backlog.md`](../plan/backlog.md)
