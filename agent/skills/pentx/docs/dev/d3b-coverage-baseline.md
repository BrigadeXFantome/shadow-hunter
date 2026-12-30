# D3b Hermetic Harness Coverage Baseline

Status: D3b implementation baseline (informational), merged via PR #74
(`239320e`) and closed on 2026-12-28. The four pre-existing production defects
found during D3b are fixed by PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80
(`78c80e8`), and PR #81 (`b865414`); PR #78 (`4ef177e`) adds opt-in quasi-real
loopback validation. This report does not change the core coverage
denominator, `pyproject.toml`, CI thresholds, or safety floors. D3c enforces
the dedicated floors in [`d3c-coverage-report.md`](d3c-coverage-report.md) and
its progressive reintegration is complete (`owscan_wrapper.py` merged via
PR #83 `0a31a83`, `tool_manager.py` merged via PR #84 `61b8834`,
`pentx_common.py` merged via PR #85 `32f3015`, `phase_scan.py` merged via
PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`,
`phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` merged
via PR #89 `5f1df3d`).
It is linked from the
D3 contract in [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md).

Date: 2026-12-27 (updated 2026-12-30).

## Scope and method

D3b adds a hermetic harness with temporary fake binaries, loopback HTTP
fixtures, real `RunContext`/gate/scope decisions, direct wrapper contracts, and
parser error/injection fixtures:

- `scripts/tests/_hermetic_harness.py`: fixture server, fake tools, network and
  subprocess guards, gate/context builders, and loopback HTTP transport.
- `scripts/tests/test_hermetic_phases.py`: full phase 1-4 runs and real
  scope/gate/budget/tier/safe-mode paths.
- `scripts/tests/test_hermetic_wrappers.py`: `owscan_wrapper.py` and
  `tool_manager.py` boundaries with fake PHP, fake `onex`/`sh`, and no host
  installation.
- `scripts/tests/test_hermetic_common.py`: direct `pentx_common.py` evidence,
  redaction, HTTP raw/requests branches, observation/profile hooks, loopback
  port/directory helpers, and command helpers.

The baseline was measured from `agent/skills/pentx/scripts` using the full
default test suite with a reviewer-local coverage configuration that removes
only the `omit` list (a temporary file, not committed) and then filters the
report to the seven excluded modules:

```bash
coverage run --rcfile=/tmp/d3b-coverage.rc --source=lib \
  -m unittest discover -s tests -q
coverage report --rcfile=/tmp/d3b-coverage.rc \
  --include="lib/phase_recon.py,lib/phase_scan.py,lib/phase_vuln.py,lib/phase_exploit.py,lib/owscan_wrapper.py,lib/tool_manager.py,lib/pentx_common.py"
```

Local run: **1303 tests OK**, coverage 7.18.0, Python from `.venv` on Termux.
At the D3b baseline, the committed `pyproject.toml` excluded these seven modules
from the core denominator; D3c implements the dedicated CI job/report while
keeping `pyproject.toml` unchanged until separate progressive reintegration
changes.

## Per-module baseline

| Module | Statements | Missed | Coverage | D3c dedicated floor reference |
|---|---:|---:|---:|---|
| `phase_recon.py` | 362 | 58 | 84.0% | >= 60% per legacy wrapper |
| `phase_scan.py` | 380 | 44 | 88.4% | >= 60% per legacy wrapper |
| `phase_vuln.py` | 417 | 99 | 76.3% | >= 60% per legacy wrapper |
| `phase_exploit.py` | 274 | 55 | 79.9% | >= 60% per legacy wrapper |
| `owscan_wrapper.py` | 91 | 2 | 97.8% | >= 60% per legacy wrapper |
| `tool_manager.py` | 131 | 5 | 96.2% | >= 60% per legacy wrapper |
| **Six legacy wrappers aggregate** | **1655** | **263** | **84.1%** | **>= 70% aggregate** |
| `pentx_common.py` (separate report) | 986 | 194 | 80.3% | >= 75% separate |
| **Seven-module total** | **2641** | **457** | **82.7%** | informational only |

These numbers are the historical D3b baseline. They show that the current
default suite exceeds the D3c floor values, but D3b does not enforce them. D3c
adds the dedicated CI job/report in [`d3c-coverage-report.md`](d3c-coverage-report.md);
modules must still be reintroduced into the main denominator progressively with
core `>= 85%` and safety `>= 90%` preserved.

## Observations from D3b testing

- The hermetic harness detects any unexpected external DNS/HTTP destination or
  non-fixture subprocess executable and fails the test instead of silently
  falling back to host tools or network.
- The default suite does not require `requests`, `bs4`, or host security tools.
  The phase 2 fixture uses the loopback HTTP transport and a test-scoped
  `BeautifulSoup` stub when `bs4` is absent in CI.
- Phase 1-3 scope denials stop before tools, requests, or phase artifacts. A
  phase 4 denied gate blocks `PROBE`/`CRED_BRUTE`/`DATA_ACCESS`/`EXPLOIT_OTHER`
  actions and produces no requests or findings; the phase 4 directory may still
  contain empty post-exploitation JSON reports.
- Four pre-existing production defects were observed while building D3b and
  were intentionally left to separate fix PRs; they are now fixed with
  regression tests and D3b is closed:
  - `pentx_common._http_raw` omitted the final blank line for bodyless requests
    and hardcoded status `200`, so the raw fallback timed out against a
    conforming server and misreported status. Fixed by PR #77 (`4a93593`),
    which also honors `--skip-nuclei` and adds opt-in `--offline` /
    `--loopback-only` network isolation in `pentx.py`. D3b used a fake socket
    for the raw success/error contract and loopback timeout coverage, and
    injected its own HTTP transport for fixture-backed phases.
  - `phase_vuln.csrf_checks` used `BeautifulSoup` without guarding the optional
    dependency. Fixed by PR #81 (`b865414`) with a guarded import and CSRF
    protection when `bs4` is unavailable; D3b used a test-scoped stub so CI
    without `bs4` could run.
  - `phase_scan.parse_nmap` looked up a `portid` child element instead of the
    XML attribute, yielding `port=0` for nmap open-port/vulnerability findings.
    Fixed by PR #80 (`78c80e8`) to parse the `portid` XML attribute.
  - `phase_exploit._gate_profile` returned a cached runtime profile before
    calling `gate.require` when a runtime directive applied. Fixed by PR #79
    (`3a41b15`) to apply gate checks before the cached runtime profile.

PR #78 (`4ef177e`) adds opt-in quasi-real loopback validation
(`scripts/quasi_real_validation.py --opt-in` or
`PENTX_QUASI_REAL_OPT_IN=1`, disabled by default, internal loopback guard,
redacted JSON report). It does not accept `--loopback-only`; that flag is the
separate opt-in `pentx.py` network-isolation mode from PR #77, which permits
only literal loopback hosts and blocks subprocesses.

## Related documents

- [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md)
- [`testing.md`](testing.md), [`release.md`](release.md)
- [`plan/status.md`](../plan/status.md), [`plan/backlog.md`](../plan/backlog.md)
