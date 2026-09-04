---
description: VAPT Report Template (copy and fill per engagement)
---
# VAPT Report — {{TARGET}}

**Engagement:** {{ENGAGEMENT_ID}}
**Date:** {{DATE}}
**Assessor:** {{ASSESSOR}}
**Scope:** {{SCOPE}}

---

## Executive Summary

| Metric | Count |
|--------|-------|
| Critical | {{CRITICAL}} |
| High      | {{HIGH}} |
| Medium    | {{MEDIUM}} |
| Low       | {{LOW}} |
| Info      | {{INFO}} |
| **Total** | **{{TOTAL}}** |

{{EXECUTIVE_SUMMARY}}

## Scope & Rules of Engagement

| Item | Detail |
|------|--------|
| Target(s) | {{TARGETS}} |
| Authorization | {{AUTHORIZATION}} |
| Duration | {{DURATION}} |
| Constraints | {{CONSTRAINTS}} |

---

## Findings

{{FINDINGS }}

Each finding includes:
1. **Description** — What was discovered and how
2. **Evidence** — Raw data from the tool output
3. **Proof of Concept** — Step-by-step reproduction with exact request/response
4. **Risk Rating** — Severity + CVSS score
5. **Remediation** — Specific fix guidance

---

## Methodology

| Phase | Tools Used | Status |
|-------|-----------|--------|
| 1. Reconnaissance | subfinder, amass, httpx, nuclei | ✅ Complete |
| 2. Deep Scanning | nmap, ffuf, nikto | ✅ Complete |
| 3. Vuln Assessment | sqlmap, nuclei, custom probes | ✅ Complete |
| 4. Exploitation + PoC | sqlmap, curl/requests, http helpers | ✅ Complete |
| 5. Reporting | Pentx report generator | ✅ Complete |

---

## Appendix: Raw Tool Outputs

(see phase1-recon/, phase2-scan/, phase3-vuln/, phase4-exploit/ directories)
