---
name: pentx
description: Advanced 5-phase VAPT (Vulnerability Assessment & Penetration Testing) agent that uses advanced web-app and server pentest tools (nmap, nuclei, sqlmap, httpx, ffuf, nikto, amass) to perform recon, scanning, vuln assessment, exploitation with detailed PoC, and reporting. Generates detailed proof-of-concept for every finding. Only run against authorized targets.
compatibility: Requires python3 with requests+beautifulsoup4. Works best with nmap nuclei httpx sqlmap ffuf nikto amass subfinder installed.
metadata:
  phases: "5"
  category: "security/vapt"
  output_format: "html+markdown+json"
---

# Pentx — Advanced VAPT Agent

Pentx is a specialized security-testing skill that executes the **5 phases of
penetration testing** in order and produces a detailed report with
**working Proof-of-Concept (PoC)** for every confirmed vulnerability.

---

## ⚠️ AUTHORIZATION GATE (mandatory)

> Never run Pentx against a system you do **not** own or lack **written
> authorization** to test. Pentx is for authorized security testing only.

Before Phase 1, confirm & record:
1. **Target scope** (hostnames / IP ranges / URLs) — exactly what is in-bounds.
2. **Written authorization** / signed engagement letter.
3. **Rules of Engagement** (time window, non-destructive only).
4. **Safe-word / stop condition** (e.g., any impact to production).

The agent will refuse to proceed past Phase 1 until these are satisfied.

---

## Tool Stack (multi-capability & high-accuracy)

### Core Tools (Required)
| Tool | Why it's chosen | Phase(s) |
|------|-----------------|----------|
| `nmap` | port scan + `-sV` version + NSE vuln/auth/exploit scripts. One tool = discovery+enum+vuln. | 2,4 |
| `nuclei` | 1000s of templates: CVEs, web vulns, misconfig, exposures, tech detect. Low false-positive template matching. | 1,3 |
| `httpx` | probing + tech-stack `-tech-detect` + TLS fingerprint + title + server. Precise live-host inventory. | 1,2 |
| `sqlmap` | SQLi detection + exploitation + DB fingerprint + controlled dump. The gold standard for SQLi accuracy. | 3,4 |
| `ffuf` | directory/file + vhost + parameter fuzzing with status filters to cut false-positives. | 2,3 |
| `python3 (requests,bs4)` | PoC replay, custom probes, TLS check, auth checks. **Authoritative output source.** | 3,4,5 |

### Optional Tools (Install via onex)
| Tool | Why it's chosen | Phase(s) |
|------|-----------------|----------|
| `nikto` | web-server misconfig, outdated components, dangerous files. | 2 |
| `amass`+`subfinder` | redundant subdomain sources → deduped accurate asset list. | 1 |
| `owscan` | web vulnerability scanner — supplements nuclei with additional detection. | 1,3 |

### Tool Manager (onex integration)
onex is a package manager for 370+ hacking tools. Use it to install missing pentx tools:
```bash
# Check tool status
python3 lib/tool_manager.py status

# Auto-install all missing tools
python3 lib/tool_manager.py auto

# Install specific tool
python3 lib/tool_manager.py install nikto
python3 lib/tool_manager.py install amass
python3 lib/tool_manager.py install subfinder

# List all available onex tools
python3 lib/tool_manager.py list
```

### OWScan Integration
owscan supplements nuclei in Phase 1 and Phase 3 for additional web vuln detection:
```bash
# Manual owscan run
php tools/owscan/owscan.php -u https://target.com:4280/

# Via pentx wrapper (auto-parses findings)
python3 lib/owscan_wrapper.py https://target.com:4280/ output/owscan
```

Python fallbacks (`lib/pentx_common.py`) exist for port-scan, dir-brute and HTTP
PoC capture, so the skill never silently skips a phase when a binary is missing.

See `references/tools-matrix.md` for the full accuracy/correlation strategy.

---

## Quick Start

### 0. Install missing tools (first time)
```bash
cd ~/.pi/agent/skills/pentx/scripts
python3 lib/tool_manager.py auto
# Or install specific tools:
# python3 lib/tool_manager.py install nikto
# python3 lib/tool_manager.py install amass
```

### 1. Check available tools
```bash
bash tools_check.sh
# Or via Python:
# python3 lib/tool_manager.py status
```

### 2. Run the full 5-phase pipeline
```bash
python3 pentx.py https://target.example.com
```

This runs **all 5 phases** and writes to `output/`:
- `output/report.html`   — executive summary + detailed PoC cards
- `output/report.md`     — full technical report
- `output/exec-summary.md`— leadership summary
- `output/findings-merged.json` — machine-readable findings
- `output/poc-full/*.txt` — individual PoC artifacts

### 3. Run a single phase
```bash
python3 pentx.py https://target.example.com --phase 1   # recon only
python3 pentx.py https://target.example.com --phase 3   # vuln assessment
python3 pentx.py output                                  # regenerate report
```

### 4. Skip active exploitation (read-only assessment)
```bash
python3 pentx.py https://target.example.com --no-exploit
```

### 5. Target with non-standard port
```bash
python3 pentx.py https://target.com:4280/
```

### 6. Fast mode (skip nmap, nuclei only)
```bash
python3 pentx.py https://target.com --fast
```

### 7. Run owscan separately
```bash
# Direct PHP execution
php tools/owscan/owscan.php -u https://target.com:4280/

# Via wrapper (auto-parses to pentx format)
python3 lib/owscan_wrapper.py https://target.com:4280/ output/owscan
```

---

## Phase-by-Phase Workflow (for the agent)

The agent should invoke `/skill:pentx` or run these commands directly, in order.

### Phase 1 — Reconnaissance & Asset Inventory
**Command:** `python3 pentx.py <target> --phase 1`
**Deliverable:** `output/phase1-recon/{assets.txt, live.txt, findings.jsonl}`
- Enumerate subdomains (amass, subfinder) → `assets.txt`.
- Probe live hosts + tech stack (httpx) → `live.txt`.
- Run nuclei quick scan; findings logged as **Potential**.

### Phase 2 — Deep Scanning & Enumeration
**Command:** `python3 pentx.py <target> --phase 2`
**Deliverable:** `output/phase2-scan/{nmap_vuln.xml, ffuf/, nikto.txt, findings.jsonl}`
- `nmap -sV --script=vuln,auth,exploit,discovery,default` (+ `-O` if root).
  *OS detection needs root; Pentx runs version + NSE scripts only.*
- Web content fuzzing (ffuf) + nikto.
- Cross-validate nmap ports vs httpx lives → mark Confirmed.

### Phase 3 — Vulnerability Assessment + PoC
**Command:** `python3 pentx.py <target> --phase 3`
**Deliverable:** `output/phase3-vuln/{sqlmap/, findings.jsonl}`
- SQLi (sqlmap, safe `--batch`), LFI/XSS/SSRF probes, security-headers, TLS check.
- **Every confirmed vuln gets a PoC** (captured request/response).

### Phase 4 — Exploitation & PoC Generation
**Command:** `python3 pentx.py <target> --phase 4`
**Deliverable:** `output/phase4-exploit/{findings.jsonl, poc/*.txt}`
- Safe, reversible validation only.
- sqlmap `--dump` (one table) for confirmed SQLi; default-cred test; banner grab.
- PoC artifact files generated per finding.

### Phase 5 — Reporting
**Command:** `python3 pentx.py output --phase 5`  *(or run full pipeline)*
**Deliverable:** `output/{report.html, report.md, exec-summary.md, findings-merged.json, poc-full/}`
- Merges all findings, dedups, classifies Confirmed/Potential/Info.
- Full technical report + executive summary + detailed PoC for each finding.

> See `references/methodology.md` for the detailed methodology, PoC template, and
> severity/CVSS guidance.

---

## PoC Format (enforced)

Every Confirmed finding MUST include a reproducible PoC. The report generator
emits, for each finding:

1. **Description** + CWE + affected endpoint/parameter.
2. **Evidence** — raw tool output.
3. **Proof of Concept** — exact HTTP request → HTTP response that demonstrates the
   vulnerability (e.g., SQLi boolean `1=1` vs `1=0` differing response, LFI reading
   `/etc/passwd`, reflected XSS payload unencoded).
4. **Severity** (CVSS v3.1).
5. **Remediation** — specific, actionable fix.
6. **Impact** — what an attacker achieves.

PoC artifacts are written to `output/poc-full/poc-<host>-<port>-<name>.txt`.

---

## Accuracy Controls
- **Two-source confirmation:** a finding is `Confirmed` only if ≥2 tools agree or a
  manual PoC succeeds; otherwise `Potential`.
- **PoC required for Confirmed:** no finding reaches `Confirmed` without a captured
  `poc_request`/`poc_response`.
- **Severity grounded in CVSS:** numeric CVSS + business context, never guessed.
- **Deduplication:** findings keyed by `host:port:category:name`, merged across phases.

---

## Safety Rules
- **Only authorized targets.**
- **Read-only by default.** `--no-exploit` skips Phase 4.
- **No destructive payloads.** No DoS, no data destruction, no lateral movement.
- sqlmap run with `--batch` (non-interactive) and limited `--level/--risk`.
- All HTTP probes use short timeouts; stop on impact.

---

## Output Structure
```
output/
├── phase1-recon/        # recon assets, live hosts, nuclei, findings
├── phase2-scan/         # nmap xml, ffuf, nikto, findings
├── phase3-vuln/         # sqli, lfi/xss/ssrf/header/tls PoCs + findings
├── phase4-exploit/      # poc artifacts, banner verification
├── report.html          # HTML report (exec + PoC cards)
├── report.md            # Full technical Markdown report
├── exec-summary.md      # Leadership summary
├── findings-merged.json # Machine-readable findings
└── poc-full/            # Per-finding PoC .txt artifacts
```

---

## Files in this skill
- `scripts/pentx.py` — main orchestrator (run all phases)
- `scripts/tools_check.sh` — tool availability check
- `scripts/lib/pentx_common.py` — shared: findings store, HTTP PoC capture, fallback scanners
- `scripts/lib/phase_recon.py` — Phase 1
- `scripts/lib/phase_scan.py` — Phase 2
- `scripts/lib/phase_vuln.py` — Phase 3
- `scripts/lib/phase_exploit.py` — Phase 4
- `scripts/lib/report_gen.py` — Phase 5
- `scripts/lib/tool_manager.py` — onex integration (install missing tools)
- `scripts/lib/owscan_wrapper.py` — owscan integration (web vuln scanning)
- `tools/onex/` — onex package manager (370+ tools)
- `tools/owscan/` — owscan web vulnerability scanner
- `references/methodology.md` — 5-phase methodology, PoC template, CVSS guide
- `references/tools-matrix.md` — tool capabilities & accuracy strategy
- `assets/report_template.md` — report template
