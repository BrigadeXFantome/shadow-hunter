# D3b Hermetic Harness Coverage Baseline

Status: D3b implementation baseline (informational), merged via PR #74
(`239320e`). This report does not change the core coverage denominator,
`pyproject.toml`, CI thresholds, or safety floors. D3c enforces the dedicated
floors in [`d3c-coverage-report.md`](d3c-coverage-report.md). It is linked from
the D3 contract in [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md).

Date: 2026-12-27.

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
The committed `pyproject.toml` still excludes these seven modules from the core
denominator; D3c implements the dedicated CI job/report while keeping
`pyproject.toml` unchanged until separate progressive reintegration changes.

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
- Existing production defects observed while building D3b are intentionally not
  fixed in this harness change (security fixes must be isolated in their own
  commit/PR with regression tests):
  - `pentx_common._http_raw` omits the final blank line for bodyless requests
    and hardcodes status `200`, so the raw fallback times out against a
    conforming server and misreports status. D3b uses a fake socket for the raw
    success/error contract and loopback timeout coverage, and injects its own
    HTTP transport for fixture-backed phases.
  - `phase_vuln.csrf_checks` uses `BeautifulSoup` without guarding the optional
    dependency; D3b uses a test-scoped stub so CI without `bs4` can run.
  - `phase_scan.parse_nmap` looks up a `portid` child element instead of the
    XML attribute, yielding `port=0` for nmap open-port/vulnerability findings.
  - `phase_exploit._gate_profile` returns a cached runtime profile before
    calling `gate.require` when a runtime directive applies; D3b exercises
    fresh contexts and real gate denials, and does not change that behavior.

## Related documents

- [`legacy-wrapper-harness.md`](legacy-wrapper-harness.md)
- [`testing.md`](testing.md), [`release.md`](release.md)
- [`plan/status.md`](../plan/status.md), [`plan/backlog.md`](../plan/backlog.md)
