# D3c Dedicated Legacy Coverage Report

Status: D3c dedicated coverage job/report merged via PR #75 (`ba699e2`); D3d
is merged via PR #76 (`3414ded`), the four D3b defects are fixed by PR #77,
#79, #80, and #81, and PR #78 adds opt-in quasi-real loopback validation
(`scripts/quasi_real_validation.py --opt-in` or `PENTX_QUASI_REAL_OPT_IN=1`,
disabled by default, internal loopback guard, redacted JSON report;
`--loopback-only` remains the separate `pentx.py` network-isolation mode from
PR #77). The main coverage denominator in `scripts/pyproject.toml` is
unchanged; progressive removal of the excluded modules remains the next `todo`
in separate reviewable changes after the dedicated floors hold in CI.

Date: 2026-12-27.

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

Validation on Termux with Python 3.14.4 and coverage 7.18.0 on 2026-12-27:

- Dedicated legacy coverage run: **1313 tests OK** in 221.390 s.
- `scripts/tests/test_legacy_coverage.py`: **10 tests OK** (floor boundaries,
  separate `pentx_common.py` floor, failure exit codes, missing/malformed data,
  workflow matrix/config contract and unchanged core/safety thresholds).
- Core coverage (existing `pyproject.toml` denominator): **87.6%** (`>= 85%`).
- Safety-module coverage: **93.4%** (`>= 90%`).
- `test_security_hygiene.py`: production `shell=True` check passes.

Dedicated report from the local run:

| Scope | Covered | Statements | Coverage | Floor | Status |
|---|---:|---:|---:|---:|---|
| `lib/phase_recon.py` | 302 | 362 | 83.4% | >= 60% | PASS |
| `lib/phase_scan.py` | 336 | 380 | 88.4% | >= 60% | PASS |
| `lib/phase_vuln.py` | 318 | 417 | 76.3% | >= 60% | PASS |
| `lib/phase_exploit.py` | 219 | 274 | 79.9% | >= 60% | PASS |
| `lib/owscan_wrapper.py` | 89 | 91 | 97.8% | >= 60% | PASS |
| `lib/tool_manager.py` | 126 | 131 | 96.2% | >= 60% | PASS |
| Six legacy wrappers aggregate | 1390 | 1655 | 84.0% | >= 70% | PASS |
| `lib/pentx_common.py` (separate report) | 792 | 986 | 80.3% | >= 75% | PASS |

## Next steps

Progressive reintegration into the main coverage denominator is intentionally
not part of this dedicated job/report change. Each module removal remains a
separate reviewable change, preserving core `>= 85%` and safety `>= 90%`;
`pentx_common.py` is considered separately after its direct contract tests.
D3d real/soak validation is merged via PR #76 (`3414ded`; 17 D3d tests, 1330
tests OK at merge) with the opt-in loopback lab, smoke, simulated 4-hour soak,
and manual authorized-target runbook in
[`d3d-validation-runbook.md`](d3d-validation-runbook.md). The four
pre-existing production defects recorded in the D3b baseline are fixed by PR
#77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`), and PR #81
(`b865414`); D3b and D3d are closed, and D3c progressive reintegration remains
the next lot. `main` is at `b865414` (updated 2026-12-28).

## Related documents

- [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md)
- [`d3b-coverage-baseline.md`](d3b-coverage-baseline.md)
- [`testing.md`](testing.md), [`release.md`](release.md)
- [`plan/status.md`](../plan/status.md), [`plan/backlog.md`](../plan/backlog.md)
