# Projet-Shadow

> **Naming (ADR-0026):** **Projet-Shadow** is the display name and `projet-shadow` the repository/local slug. The runtime namespace remains `pentx` (`PENTX_*`, `.pentx`, `agent/skills/pentx`, `scripts/pentx.py`); the root configuration is `projet-shadow.jsonc`. The GitHub rename is a separate authorized cutover; active clone instructions below use the current remote URL.

Autonomous bug-hunting harness — paste a URL, get a report. Missions run under a signed mandate unless `--gate-absent` is explicitly declared and audited; legacy `--autonomy assisted`/`full` flags remain workflow aliases for plan approval, never authorization bypasses. Uses OWASP Top 10 2021 as its vulnerability framework. Evidence artifacts verify declared SHA-256 hashes against persisted bytes, downgrade invalid `Confirmed` findings to `Suspected`, and keep unchanged PoC refreshes idempotent ([ADR-0016](agent/skills/pentx/docs/adr/0016-evidence-artifact-write-integrity-and-poc-refresh.md)); new findings and artifacts use schema v3 with explicit `client`/`lab`/`ctf` engagement modes, preserve legacy v1/v2 compatibility without inventing modes, reject conflicts and future versions, and record evidence lifecycle events in the hash-chained `evidence_audit.jsonl` journal ([ADR-0017](agent/skills/pentx/docs/adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md)).

> **Current status (2027-01-02):** `main` is at `fbe82b9` (PR #104). Phase 0, Sprints 0–5, C1–C4, D1, D2, D4, D6, D3a–D3d, Lots 1–3, Option A (`8bc510e`), D5 (PR #94, `ff11141`), E2a (PR #95, `773ad50`), E2b (PR #96, `9533a92`), E3a.0/E3a.1 (PR #97, `ef78b36`), E3a.2 (PR #98, `b4a6075`), E3a.3 (PR #99, `72cc4c5`) and PR #100–#104 (`e02c3ef`, `2d535a9`, `86f0e64`, `46bb47c`, `fbe82b9`) are complete and merged. D3c is closed with all seven legacy modules reintegrated (`phase_vuln.py` via PR #89, `5f1df3d`, `omit = []`). D5 is docs-only: ADR-0018 is Accepted; ADR-0019, ADR-0020, ADR-0021 and ADR-0025 are Accepted after the merged E2a/E2b/E3a implementations, while ADR-0022, ADR-0023 and ADR-0024 remain Proposed and are not implemented/deferred. E3a.2 adds the strict rootless `isolated-container` backend; E3a.3 adds the checksum-pinned loopback proxy relay, preflight, and container CI; remote execution remains deferred. ADR-0026 (Projet-Shadow rename with stable `pentx` runtime identifiers) and ADR-0027 (modular monorepo in place) are Accepted and merged via PR #100 (`e02c3ef`); PR #101 updates the clone URL, PR #102 adds the hash-pinned `requirements.lock`, PR #103 makes `install.sh` and CI consume it with `--require-hashes`, and PR #104 makes AF_UNIX test fixtures robust to long `TMPDIR` without changing the 103-byte runtime limit. D2c is deferred; E3b, E1, and E4 are not engaged. See [`status.md`](agent/skills/pentx/docs/plan/status.md) for the single source of truth and [`docs/`](agent/skills/pentx/docs/README.md) for documentation. Do not use the runtime on targets without explicit authorization.

> **Runtime model:** Pentx runs a single agent on one mission branch at a time (`branch_id` defaults to `main`). The mission controller and its `ActionExecutor` are the single execution engine. Branch suspension, budgets, and circuit breaking are safety/isolation controls, not parallel multi-agent or multi-branch orchestration. C1–C3 add internal runtime contracts, a closed command service, an immutable module registry, and immutable module bindings, without dynamic loading or extra authority. C4 provides the `pentx command` operator CLI over the closed command service and durable branch leases. `--swarm` and `--obscura` are unavailable and explicitly rejected with exit code 2.

## Documentation

- [Vision and safety principles](agent/skills/pentx/docs/VISION.md)
- [Architecture Decision Records](agent/skills/pentx/docs/adr/README.md)
- [Operator plan and status (FR)](agent/skills/pentx/docs/plan/README.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Usage

```bash
projet-shadow "pentest https://target.example.com"
```

That's it. The agent runs the mission controller OODA flow (recon → scan → vuln → optional exploit → report) and writes evidence-backed findings plus any unresolved data gaps. Default mission artifacts are written to a durable session workspace under `output/sessions/<session-id>/`; list sessions with `pentx.py --list-sessions` and resume with `--session last`.

## Install

Prerequisites: Python 3.11+, git, and the assessment tools you plan to use on `PATH` (for example nmap, nuclei, httpx, sqlmap, ffuf). Python runtime dependencies (`requests`, `beautifulsoup4`, `idna`) are declared in `agent/skills/pentx/scripts/requirements.txt`, hash-pinned with their transitive dependencies in `agent/skills/pentx/scripts/requirements.lock`, and installed by `./install.sh` with `--require-hashes`.

```bash
git clone https://github.com/BrigadeXFantome/Projet-Shadow.git ~/projet-shadow
cd ~/projet-shadow
./install.sh
./install.sh --check
```

The GitHub repository was renamed from `shadow-hunter` to `projet-shadow`
(ADR-0026); historical pull request links below retain the former name.

`./install.sh` is the single entry point for this repository. It creates a local
`.venv`, installs the runtime dependencies from the hash-pinned
`requirements.lock` with `--require-hashes` (or from `pyproject.toml` when it has
a `[project]` table), and never runs system package managers or writes outside
the checkout. It fails closed when the lockfile is missing, malformed,
inconsistent with `requirements.txt`, or incompatible with the current
platform/Python instead of falling back to unpinned requirements. `--check` is
strictly read-only and verifies installed versions against the lockfile.

Optional flags:
- `--with-node`: install `agent/npm` dependencies only when `agent/npm/package.json` exists; fails clearly otherwise.
- `--full`: `--with-node` plus Python development requirements when present.

Node/pi setup is opt-in; core mission and CLI execution use the local Python
environment and tools already installed on `PATH`.

Watch full video on how to use:

https://youtu.be/R-Pdb5nRzsU?si=7SkOHnEWVPSPm1ZG

## Run

```bash
projet-shadow "pentest https://target.example.com"   # single-command hunt
projet-shadow --print "pentest https://target"        # non-interactive
projet-shadow                                         # interactive
```

### Direct pentx usage (without agent)

```bash
cd ~/projet-shadow/agent/skills/pentx/scripts
python3 pentx.py https://target.example.com        # mission controller (ActionExecutor)
python3 pentx.py https://target --no-exploit        # skip exploitation
python3 pentx.py https://target --fast              # skip nmap + nuclei
python3 pentx.py https://target --safe-mode         # only PASSIVE/SCAN without approval
python3 pentx.py --list-sessions                    # list durable sessions
python3 pentx.py --check                            # check tool availability
python3 pentx.py --tools status                     # same check via tool manager
python3 tools_check.sh                              # same shell check
python3 pentx.py --tools auto                       # install missing tools via onex
```

---

## OWASP Top 10 2021 Coverage

| OWASP | Category | How It's Tested |
|-------|----------|-----------------|
| **A01** | Broken Access Control | Exposed endpoints (`/admin`, `/api/users`, `.env`, `/swagger`), IDOR probes |
| **A02** | Cryptographic Failures | TLS protocol/cipher checks, cert expiry, weak ciphers (RC4/DES/3DES/NULL/EXPORT) |
| **A03** | Injection | SQLi (sqlmap `--batch`), XSS (reflection probes), LFI/RFI (path traversal), OS command injection (nuclei) |
| **A04** | Insecure Design | Partial — business logic needs manual review |
| **A05** | Security Misconfiguration | Headers (HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy), CORS wildcard, directory listing, server version |
| **A06** | Vulnerable Components | nmap `-sV` version detection, nuclei CVE templates (13k+), tech-stack fingerprint |
| **A07** | Auth Failures | Cookie flags (Secure, HttpOnly, SameSite), open redirect, session fixation (nuclei) |
| **A08** | Data Integrity | CSRF probes, deserialization (nuclei templates), SRI missing |
| **A09** | Logging Failures | Not remotely testable — reported as Info |
| **A10** | SSRF | Internal endpoint probes (127.0.0.1, metadata 169.254.169.254, file://) |

### Phase 3 check breakdown

| Check | Function | What It Finds |
|-------|----------|---------------|
| 3a | `sqli_check` | SQL injection (boolean, error, union-based) via sqlmap |
| 3b | `lfi_check` | Local file inclusion, path traversal, RFI |
| 3c | `xss_check` | Reflected XSS via common params (q, search, query, name, input…) |
| 3d | `ssrf_check` | Server-side request forgery via url/redirect/file params |
| 3e | `security_headers` | Missing security headers, CORS wildcard |
| 3f | `tls_check` | Weak TLS protocols, weak ciphers, cert expiry |
| 3g | `_weak_auth_checks` | Cookie flags, exposed endpoints, open redirect |

---

## Agent Stack

| Layer | What | Where |
|-------|------|-------|
| Orchestrator | `Projet-Shadow` (sisyphus template) | `projet-shadow.jsonc` |
| Agents | oracle, librarian, explore, sisyphus-junior, metis, momus, multimodal-looker, pentx | `projet-shadow.jsonc#agents` |
| Provider | 9router (local proxy at localhost:20128) | `agent/settings.json`, `agent/models.json` |
| Extensions | oh-my-pi (orchestrator), pi-9router-ext (9router provider) | `agent/npm/` |
| Local extensions | acp-subagent, video-analyzer, call_vision, extract_frames, silence_trimmer | `agent/extensions/` |
| Built-in tools | read, bash, edit, write, grep, find, ls | pi runtime |

Provider credentials are not stored in the repository. `agent/models.json` contains a placeholder; put any local override in untracked `agent/models.local.json` or provide `PENTX_9ROUTER_API_KEY` in the environment.

### pentx skill structure

```
agent/skills/pentx/
├── SKILL.md                           # skill instructions
├── scripts/
│   ├── pentx.py                       # main orchestrator CLI
│   ├── tools_check.sh                 # tool availability check
│   └── lib/
│       ├── pentx_common.py            # shared utilities, HTTP, findings store
│       ├── phase_recon.py             # Phase 1: recon (amass/subfinder, httpx, nuclei)
│       ├── phase_scan.py              # Phase 2: scan (nmap vuln scripts, ffuf, nikto)
│       ├── phase_vuln.py              # Phase 3: vuln assessment (sqlmap, XSS, LFI, SSRF, headers, TLS, auth)
│       ├── phase_exploit.py           # Phase 4: exploitation (safe PoC generation)
│       ├── report_gen.py              # Phase 5: HTML + Markdown + JSON + executive summary
│       ├── tool_manager.py            # onex integration (install missing tools)
│       └── owscan_wrapper.py          # owscan integration
├── tools/
│   ├── onex/                          # onex package manager (370+ tools)
│   └── owscan/                        # owscan web vulnerability scanner
├── references/
│   ├── methodology.md                 # 5-phase methodology, CVSS scoring guide
│   └── tools-matrix.md                # tool capabilities & accuracy strategy
└── assets/
    ├── banner.svg
    └── report_template.md
```

### How phases connect

```
Phase 1 (Recon)           Phase 2 (Scan)           Phase 3 (Vuln)
  subdomains ──────────►  open ports ──────────►   SQLi/LFI/XSS
  live hosts ──────────►  services ─────────────►  SSRF/headers
  nuclei quick ─────────►  nuclei deep ──────────►  auth/cookie checks
                          ffuf dirs ─────────────►  TLS config
                                    │                │
                                    ▼                ▼
Phase 4 (Exploit)         Phase 5 (Report)
  PoC artifacts ─────────► HTML + Markdown
  safe validation ───────► findings-merged.json
  banner grab ───────────► poc-full/*.txt
```

---

## Tool Check

```bash
cd ~/projet-shadow/agent/skills/pentx/scripts
bash tools_check.sh
```

```
─── Core Tools (Required) ───
  ✅ nuclei
  ✅ httpx
  ✅ sqlmap
  ✅ ffuf
  ✅ nmap
  ✅ python3

─── Optional Tools ───
  ⚠️ nikto, amass, subfinder, gobuster, wpscan, hydra, masscan, whatweb

─── Python Packages ───
  ✅ requests, beautifulsoup4, idna
```

Install optional tools: `python3 pentx.py --tools auto` (direct equivalent: `python3 lib/tool_manager.py auto`). Tool installation succeeds only when the binary is available in `PATH`; a zero `onex` exit code alone is not reported as success.

---

## Output Structure

```
output/
├── phase1-recon/           # subdomains, live hosts, nuclei quick, tech-stack
├── phase2-scan/            # nmap XML, ffuf dirs, nikto, findings
├── phase3-vuln/            # sqlmap, LFI/XSS/SSRF PoCs, headers, TLS, auth checks
├── phase4-exploit/         # PoC artifacts, banner verification
├── report.html             # Full technical HTML report with PoC cards
├── report.md               # Full technical Markdown report
├── exec-summary.html       # One-page A4 print-ready executive summary
├── exec-summary.md         # Executive summary (Markdown mirror)
├── findings-merged.json    # Machine-readable findings (use this to dig deeper)
└── poc-full/               # Per-finding PoC .txt artifacts
```

### findings-merged.json format

```json
{
  "host": "target.example.com",
  "port": 80,
  "category": "sqli",
  "name": "SQL Injection on 'id' param",
  "severity": "Critical",
  "status": "Confirmed",
  "cvss": 9.8,
  "remediation": "Use parameterized queries / prepared statements.",
  "cwe": ["CWE-89"],
  "owasp": ["A03:2021"],
  "poc_request": "GET /?id=1' AND 1=1-- HTTP/1.1\r\nHost: target.example.com\r\n\r\n",
  "poc_response": "[sqlmap] Injection confirmed — boolean-based SQLi on id"
}
```

---

## Research / Deep Dig Behavior

After the initial mission run, Projet-Shadow reads `findings-merged.json` and iterates:

1. **Potential → Confirmed**: Run targeted sqlmap/nuclei/ffuf against specific endpoints found in report
2. **New paths**: discovered subdomains/dirs → re-run Phase 3-4 on each
3. **Diminishing returns**: stops after 3 cycles with zero new confirmed findings

This is configured in `agent/AGENTS.md`.

---

## Files

```
~/projet-shadow/
├── projet-shadow.jsonc      # orchestrator + agents (+ pentx)
├── install.sh               # local idempotent installer
├── agent/
│   ├── AGENTS.md            # execution-centric pentest behavior instructions
│   ├── settings.json        # packages, provider, theme
│   ├── models*.json         # available models (9router, anthropic)
│   ├── extensions/          # local TypeScript/Python extensions
│   ├── npm/package.json     # npm deps (oh-my-pi, pi-9router-ext)
│   └── skills/pentx/        # full pentx SKILL + scripts/tools
├── .gitignore               # excludes sessions, tmp, auth, node_modules
└── README.md                # this file
```

Ignored (never committed): `agent/auth.json`, `agent/trust.json`, `agent/models.local.json`, `agent/sessions/`, `agent/tmp/`, `agent/npm/node_modules/`, `__pycache__/`, `*.pyc`.

---

## Known Issues

- `nuclei --version` segfaults on Termux (glibc sandbox) — use `$HOME/go/bin/nuclei` (NDK-built) or the pip-installed version.
- `go install` is slow on ARM — install prebuilt tool binaries separately and put them on `PATH`.
- On Android/Termux `/usr/bin/env` not in `/usr` — Projet-Shadow uses a bash shim, not ESM wrapper.

---

## Safety

Authorized targets only. Missions require a signed mandate unless `--gate-absent` is explicitly declared and audited. Scope is fail-closed, Co-Pilot is the default mode, and Tier 3/destructive actions require two ephemeral signals or a signed window plus compensation. The runtime enforces these controls together with the S4a AssetGraph/confidence and S4b dynamic-cost/planner layers (S0, S3, and S5—including C1–C3—are promoted to `main`; S4a/S4b are not separate `main` gates). C4 (`pentx command`) is merged into `main` via PR [#63](https://github.com/BrigadeXFantome/shadow-hunter/pull/63) (`44c34cb`), D4 via PR #64 (`1819bca`), D6 via PR #65 (`c8c7869`), D1a via PR #66 (`517f34b`), D1b via PR #67 (`9f55d68`), D1 closeout via PR #68 (`006f83b`), and D2a (ADR-0015, docs-only) via PR #69 (`7746dad`); the S5 tag does not include `pentx command`. D1 is complete (ADR-0014): D1a provides the bounded compensation runner and D1b wires it into the controller. D2b-1 (runtime config, ledger, snapshot v2/migration, graph compaction) is merged via PR #70 (`3e5eba3`); D2b-2 (ops rotation, evidence pruning, `pentx storage` CLI) is merged via PR #71 (`4136d0a`), completing D2 (D2c deferred). D3b (#74) and D3d (#76) are closed, with their pre-existing defects fixed by PR #77, #79, #80, and #81; PR #78 adds opt-in quasi-real loopback validation and `--loopback-only` is the opt-in `pentx.py` network-isolation mode from PR #77. D3c is closed with all seven legacy modules reintegrated (PR #89, `5f1df3d`), and PR #90–#93 delivered Lots 1–3 and Option A (`8bc510e`). D5 is merged via PR #94 (`ff11141`; ADR-0018 Accepted), E2a via PR #95 (`773ad50`), E2b via PR #96 (`9533a92`), E3a.0/E3a.1 via PR #97 (`ef78b36`), E3a.2 via PR #98 (`b4a6075`), and E3a.3 via PR #99 (`72cc4c5`). ADR-0019, ADR-0020, ADR-0021 and ADR-0025 are Accepted; ADR-0022, ADR-0023 and ADR-0024 remain Proposed and are not implemented/deferred. PR #100 (`e02c3ef`) aligns the Projet-Shadow baseline and merges ADR-0026/ADR-0027 (Accepted); PR #101 (`2d535a9`) updates the clone URL; PR #102 (`86f0e64`) adds the hash-pinned `requirements.lock`; PR #103 (`46bb47c`) makes `install.sh` and CI consume it with `--require-hashes`; PR #104 (`fbe82b9`) makes AF_UNIX fixtures robust to long `TMPDIR` without changing the 103-byte runtime limit; `main` is at `fbe82b9`. D2c is deferred; E3b, E1, and E4 remain proposals without implementation commitment. See [SECURITY.md](SECURITY.md) and the [doctrine](agent/skills/pentx/SKILL.md).
