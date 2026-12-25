# pentest-pi

Autonomous bug-hunting harness — paste a URL, get a report. Missions run under a signed mandate unless `--gate-absent` is explicitly declared and audited; legacy `--autonomy assisted`/`full` flags remain workflow aliases for plan approval, never authorization bypasses. Uses OWASP Top 10 2021 as its vulnerability framework.

> **Program status (2026-12-25):** Phase 0 and Sprints 0–4b of the **Pentx Autonomy** program are complete and merged into `feat/pentx-autonomy`; S0 and S3 are promoted to `main` under tags `pentx-autonomy-s0` and `pentx-autonomy-s3` (S1 and S2 shipped in the S3 milestone). Sprint 4a (AssetGraph, event sourcing, confidence/invalidation, benchmark and privacy) was closed via S4a-5 PR #47 (`1816fba`); Sprint 4b (dynamic cost, goal selectors, alternatives and degraded planner fallback) was closed via S4b-5 PR #52 (`7f0b983`, 1027 tests, 88.8% coverage). Sprints 4a and 4b are not promotion gates to `main`. Sprint 5 tasks and runtime lots C1–C3 are complete on `feat/s5-business-ux`: S5-1 via PR #54 (`15c7347`), S5-2 via PR #55 (`f2bb154`), S5-3 via PR #56 (`c351543`), S5-4 via PR #57 (`ba21b61`), S5-5 via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`), C1 via PR #59 (`206ee69`), C2 via PR #60 (`ca83cc1`), and C3 via PR #61 (`63fd5af`). S5 including C1–C3 is promoted to `main` via PR [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62) (`66a2416`, tag `pentx-autonomy-s5`); the S5 release does not include `pentx command`. C4 (`pentx command`) is implemented on `feat/c4-command-cli`, rebased on `main` and pending review/merge; it adds `list`, `leases`, `lease acquire`, `lease release`, and `run branch.resume` operator commands with durable leases and hash-chained audit, without dynamic loading or extra authority. Post-C4 proposals D1–D6 and E1–E4 remain proposals only, not committed functionality. See [`agent/skills/pentx/docs/`](agent/skills/pentx/docs/README.md). Do not use the runtime on targets without explicit authorization.

> **Runtime model:** Pentx currently runs a single agent on one mission branch at a time (`branch_id` defaults to `main`). Branch suspension, budgets, and circuit breaking are safety/isolation controls, not parallel multi-agent or multi-branch orchestration. C1–C3 add internal runtime contracts, a closed command service, an immutable module registry, and immutable module bindings, without dynamic loading or extra authority. C4 adds the `pentx command` operator CLI on `feat/c4-command-cli` for the closed command service with durable branch leases. `--swarm` and `--obscura` are unavailable and explicitly rejected; only the default mission and legacy single-phase runs execute.

## Documentation

- [Vision and safety principles](agent/skills/pentx/docs/VISION.md)
- [Architecture Decision Records](agent/skills/pentx/docs/adr/README.md)
- [Operator plan and status (FR)](agent/skills/pentx/docs/plan/README.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Usage

```bash
pentest-pi "pentest https://target.example.com"
```

That's it. The agent runs the 5-phase VAPT flow (recon → scan → vuln → exploit → report) and writes evidence-backed findings plus any unresolved data gaps. Default mission artifacts are written to a durable session workspace under `output/sessions/<session-id>/`; list sessions with `pentx.py --list-sessions` and resume with `--session last`.

## Install (fresh Termux)

```bash
bash <(curl -sL https://raw.githubusercontent.com/yashas-13/pentest-pi/main/install.sh)
```
One line — installs system packages (nmap, nuclei, httpx, sqlmap, ffuf, php, go), pi + Python deps, clones repo, writes launcher, fetches nuclei templates.

### Manual Install

```bash
git clone https://github.com/yashas-13/pentest-pi.git ~/.pentest-pi
cat > "$PREFIX/bin/pentest-pi" <<'SH'
#!/data/data/com.termux/files/usr/bin/bash
export PI_CODING_AGENT_DIR="/data/data/com.termux/files/home/.pentest-pi/agent"
export PI_CODING_AGENT=true
exec node /data/data/com.termux/files/usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/cli.js "$@"
SH
chmod +x "$PREFIX/bin/pentest-pi"
```
Requires: `pi` (earendil/works pi-coding-agent) + Node.js.

####Watch full video on how to use 


https://youtu.be/R-Pdb5nRzsU?si=7SkOHnEWVPSPm1ZG


### What install.sh does

| Step | What | Package |
|------|------|---------|
| 1 | System packages | git, nodejs, python, nmap, php, golang, curl, tar, unzip |
| 2 | Prebuilt binaries | nuclei, httpx, ffuf (from GitHub releases) |
| 3 | Python tools | sqlmap, requests, beautifulsoup4, progressbar2 |
| 4 | Global npm | @earendil-works/pi-coding-agent |
| 5 | Clone repo | ~/.pentest-pi |
| 6 | Launcher | $PREFIX/bin/pentest-pi |
| 7 | Nuclei templates | 13k+ YAML templates |

## Run

```bash
pentest-pi "pentest https://target.example.com"   # single-command hunt
pentest-pi --print "pentest https://target"        # non-interactive
pentest-pi                                         # interactive
```

### Direct pentx usage (without agent)

```bash
cd ~/.pentest-pi/agent/skills/pentx/scripts
python3 pentx.py https://target.example.com        # full 5-phase pipeline
python3 pentx.py https://target --phase 1           # recon only
python3 pentx.py https://target --phase 3           # vuln assessment only
python3 pentx.py https://target --no-exploit        # skip exploitation
python3 pentx.py https://target --fast              # nuclei only (skip nmap)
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
| Orchestrator | `pentest-pi` (sisyphus template) | `pentest-pi.jsonc` |
| Agents | oracle, librarian, explore, sisyphus-junior, metis, momus, multimodal-looker, pentx | `pentest-pi.jsonc#agents` |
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
cd ~/.pentest-pi/agent/skills/pentx/scripts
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
  ✅ requests, beautifulsoup4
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

After the initial 5-phase run, pentest-pi reads `findings-merged.json` and iterates:

1. **Potential → Confirmed**: Run targeted sqlmap/nuclei/ffuf against specific endpoints found in report
2. **New paths**: discovered subdomains/dirs → re-run Phase 3-4 on each
3. **Diminishing returns**: stops after 3 cycles with zero new confirmed findings

This is configured in `agent/AGENTS.md`.

---

## Files

```
~/.pentest-pi/
├── pentest-pi.jsonc         # orchestrator + agents (+ pentx)
├── install.sh               # one-line installer for fresh Termux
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
- `go install` is slow on ARM — `install.sh` downloads prebuilt binaries instead.
- On Android/Termux `/usr/bin/env` not in `/usr` — pentest-pi uses a bash shim, not ESM wrapper.

---

## Safety

Authorized targets only. Missions require a signed mandate unless `--gate-absent` is explicitly declared and audited. Scope is fail-closed, Co-Pilot is the default mode, and Tier 3/destructive actions require two ephemeral signals or a signed window plus compensation. The runtime enforces these controls together with the S4a AssetGraph/confidence and S4b dynamic-cost/planner layers on the programme branch (S0 and S3 are promoted to `main`; S4a/S4b are not separate `main` gates). Sprint 5 tasks and C1–C3 are promoted to `main` via PR [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62) (`66a2416`, tag `pentx-autonomy-s5`). The S5 release does not include `pentx command`; C4 (`pentx command`) is implemented on `feat/c4-command-cli` for review and merge. See [SECURITY.md](SECURITY.md) and the [doctrine](agent/skills/pentx/SKILL.md).
