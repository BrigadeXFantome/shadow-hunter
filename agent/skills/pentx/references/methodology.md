# Pentx VAPT Methodology — 5 Phases

All phases MUST be completed in order. Each phase produces findings stored as
JSONL (`findings.jsonl`) inside `output/phaseN-*/`. Phase 5 merges and reports.

> **RULE OF ENGAGEMENT:** Only test systems you are explicitly authorized to test.
> Confirm scope + written authorization BEFORE Phase 1. Do NOT run destructive
> payloads. Pentx keeps exploitation to safe, reversible validation only.

---

## PHASE 1 — Reconnaissance & Asset Inventory
**Goal:** Map the attack surface. *No active exploitation.*
- Subdomain enumeration: `subfinder`, `amass` (passive). Dedup results.
- Live host probing + tech stack: `httpx` (`-tech-detect`, `-title`, `-cdn`).
- DNS records (Python fallback): `dns_lookup()`.
- Initial nuclei scan (`-tags misconfig,vuln,tech,default-login`) → Potential findings.
- **Output:** `phase1-recon/{assets.txt, live.txt, nuclei/initial.txt, findings.jsonl}`
- **Accuracy control:** Treat nuclei results as `Potential` until Phase 3/4 PoC confirms.

## PHASE 2 — Deep Scanning & Enumeration
**Goal:** Enumerate services, ports, directories, misconfigurations.
- `nmap -sV --script=vuln,auth,exploit,discovery,default` (+ `-O` if root) → parse NSE into
  `Confirmed` findings (NSE output is high-confidence).  *Note: `-O` OS fingerprint requires root.*
- Web directory/file fuzzing: `ffuf` (fallback `dir_brute()`).
- Web server hardening: `nikto`.
- **Correlation:** cross-validate nmap open ports against httpx live hosts → mark `Confirmed`.
- **Output:** `phase2-scan/{nmap_vuln.xml, ffuf/, nikto.txt, findings.jsonl}`

## PHASE 3 — Vulnerability Assessment + Proof-of-Concept
**Goal:** Identify vulns AND generate a working PoC for each.
- SQLi: `sqlmap --batch --crawl=1 --level=2 --risk=1` → if injectable, mark
  `Confirmed` + write `sqli-poc-<param>.txt` with request/response.
- LFI/RFI: probe common params (`file`,`page`,`path`,`include`,`doc`,`template`)
  with traversal payloads; confirm via file content markers.
- XSS: reflection probe on common params; confirm reflected payload (unencoded).
- SSRF: probe `url`,`redirect`,`next`,`dest` for internal resource fetch.
- Security headers / cookies / CORS: confirm missing via captured response.
- TLS/SSL: weak protocol, weak cipher, cert expiry (Python ssl).
- **Accuracy control:** every `Confirmed` finding has a `poc_request`/`poc_response`.
- **Output:** `phase3-vuln/{sqlmap/, findings.jsonl}`

## PHASE 4 — Exploitation & PoC Generation
**Goal:** Verify exploitability with SAFE, REVERSIBLE actions; finalize PoC artifacts.
- Re-capture PoC for any finding missing it (`recapture_pocs`).
- SQLi deeper: `sqlmap --dump 1` (one table, controlled) → `sqli-exploited`.
- Auth: test common default creds on login paths (safe; stop on first success).
- Banner verification: socket-grab service banners to confirm identity.
- Write `output/phase4-exploit/poc/poc-<host>-<port>-<name>.txt`.
- **NEVER:** DoS, ransomware, data destruction, pivoting, or anything not reversible.
- **Output:** `phase4-exploit/{findings.jsonl, poc/}`

## PHASE 5 — Reporting & Remediation
**Goal:** Consolidate, classify, present.
- Merge all `findings.jsonl` (dedup by key; keep highest severity + Confirmed).
- Classify: `Confirmed` (verified PoC) vs `Potential` vs `Informational`.
- Generate:
  - `output/report.html` — full technical report with detailed PoC cards
  - `output/report.md` — full technical report
  - `output/exec-summary.html` — one-page A4 print-ready executive summary
  - `output/exec-summary.md` — leadership summary (Markdown mirror)
  - `output/poc-full/poc-*.txt` — individual PoC artifacts
  - `output/findings-merged.json` — machine-readable
- **Output:** `output/{report.html, report.md, exec-summary.html, exec-summary.md, findings-merged.json, poc-full/}`

---

## PoC Template (per finding)
```
=== <VULN_NAME> [<status>] ===
Host: <host>:<port>
Severity: <sev> (CVSS <score>)
Category: <web|network|tls|dns>

--- REQUEST ---
<raw HTTP request, exact and reproducible>

--- RESPONSE ---
<raw HTTP response showing the vulnerability>

--- STEP-BY-STEP REPRODUCTION ---
1. ...
2. ...

--- IMPACT ---
<what an attacker can achieve>

--- REMEDIATION ---
<specific fix>
```

## Severity → CVSS guidance
| Severity | CVSS | Example |
|----------|------|---------|
| Critical | 9.0–10.0 | SQLi confirmed, RCE, default admin creds |
| High | 7.0–8.9 | XSS, SSRF, weak TLS, auth bypass |
| Medium | 4.0–6.9 | Missing security headers, open port w/ service |
| Low | 0.1–3.9 | Info disclosure, version banner |
| Info | 0.0 | OSINT, DNS records, tech stack |
