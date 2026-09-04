<div align="center">

![Pentx Logo](https://raw.githubusercontent.com/yashas-13/pentx-vapt-skill/main/assets/banner.png)

# 🔥 Pentx — Advanced VAPT Skill

### AI-Powered Penetration Testing Agent for Pi Coding Agent

![License](https://img.shields.io/badge/License-MIT-green.svg)
![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![Phase](https://img.shields.io/badge/Phases-5-orange.svg)
![Tools](https://img.shields.io/badge/Tools-30+-red.svg)
![Status](https://img.shields.io/badge/Status-Active-brightgreen.svg)

**Pentx** is an advanced 5-phase VAPT (Vulnerability Assessment & Penetration Testing) skill that executes full penetration testing and generates detailed Proof-of-Concept for every finding.

[![GitHub Stars](https://img.shields.io/github/stars/yashas-13/pentx-vapt-skill?style=social)](https://github.com/yashas-13/pentx-vapt-skill)
[![GitHub Forks](https://img.shields.io/github/forks/yashas-13/pentx-vapt-skill?style=social)](https://github.com/yashas-13/pentx-vapt-skill)

</div>

---

## 📸 Screenshots

<div align="center">

| Tool Check | Scan Progress | Report |
|:---:|:---:|:---:|
| ![Tools](https://raw.githubusercontent.com/yashas-13/pentx-vapt-skill/main/assets/tools-check.png) | ![Scan](https://raw.githubusercontent.com/yashas-13/pentx-vapt-skill/main/assets/scan-progress.png) | ![Report](https://raw.githubusercontent.com/yashas-13/pentx-vapt-skill/main/assets/report.png) |

</div>

---

## 🚀 Features

```
┌─────────────────────────────────────────────────────────────────────┐
│  ✅ 5-Phase Pipeline    │  Recon → Scan → Vuln → Exploit → Report  │
│  ✅ 30+ Tools           │  nmap, nuclei, sqlmap, ffuf, owscan...  │
│  ✅ Auto-Install        │  Missing tools via onex (370+ tools)     │
│  ✅ PoC Generation      │  Every finding with proof-of-concept     │
│  ✅ Multi-Format Reports│  HTML, Markdown, JSON, CSV, SARIF        │
│  ✅ Non-Standard Ports  │  Full support for custom ports           │
│  ✅ Cross-Validation    │  Two-source confirmation for accuracy    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## ⚡ Quick Start

### 1. Install Dependencies

```bash
# Auto-install all tools via onex
cd ~/.pi/agent/skills/pentx/scripts
python3 lib/tool_manager.py auto

# Or manually check
bash tools_check.sh
```

### 2. Run Full VAPT Scan

```bash
python3 pentx.py https://target.com:4280/
```

### 3. Run Single Phase

```bash
python3 pentx.py https://target.com --phase 1   # Recon only
python3 pentx.py https://target.com --phase 3   # Vuln assessment
python3 pentx.py https://target.com --phase 5   # Report only
```

### 4. Fast Mode

```bash
python3 pentx.py https://target.com --fast      # Skip nmap + nuclei
python3 pentx.py https://target.com --no-exploit # Read-only
```

---

## 🔧 Tool Stack

<div align="center">

| Tool | Purpose | Required |
|:----:|:--------|:--------:|
| ![nmap](https://img.shields.io/badge/nmap-Scan-blue) | Port/service/vuln scanning | ✅ |
| ![nuclei](https://img.shields.io/badge/nuclei-Templates-red) | Template-based vuln scanning | ✅ |
| ![httpx](https://img.shields.io/badge/httpx-Probe-green) | Live host probing | ✅ |
| ![sqlmap](https://img.shields.io/badge/sqlmap-SQLi-orange) | SQL injection automation | ✅ |
| ![ffuf](https://img.shields.io/badge/ffuf-Fuzz-purple) | Directory/file fuzzing | ✅ |
| ![nikto](https://img.shields.io/badge/nikto-Web-yellow) | Web server scanning | ⚠️ |
| ![owscan](https://img.shields.io/badge/owscan-Vuln-pink) | Web vulnerability scanner | ⚠️ |
| ![amass](https://img.shields.io/badge/amass-Recon-cyan) | Subdomain enumeration | ⚠️ |

</div>

---

## 📊 5-Phase Workflow

```
┌──────────────────────────────────────────────────────────────────────┐
│                                                                      │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
│  │   PHASE 1   │→ │   PHASE 2   │→ │   PHASE 3   │→ │   PHASE 4   │→ │   PHASE 5   │
│  │  Recon      │  │  Scan       │  │  Vuln       │  │  Exploit    │  │  Report     │
│  │             │  │             │  │             │  │             │  │             │
│  │ • Subdomain │  │ • Nmap      │  │ • SQLi      │  │ • SQLi Exp  │  │ • HTML      │
│  │ • Tech Stack│  │ • Nikto     │  │ • LFI/XSS   │  │ • Auth Test │  │ • Markdown  │
│  │ • Nuclei    │  │ • FFUF      │  │ • OWScan    │  │ • PoC Gen   │  │ • JSON/CSV  │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 🛠️ Integration

### onex Package Manager

```bash
# Check tool status
python3 lib/tool_manager.py status

# Auto-install all missing tools
python3 lib/tool_manager.py auto

# Install specific tool
python3 lib/tool_manager.py install nikto

# List all 370+ tools
python3 lib/tool_manager.py list
```

### owscan Web Scanner

```bash
# Run owscan standalone
php tools/owscan/owscan.php -u https://target.com:4280/

# Via wrapper (auto-parses to pentx format)
python3 lib/owscan_wrapper.py https://target.com:4280/ output/owscan
```

---

## 📁 Output Structure

```
output/
├── phase1-recon/        # Recon assets, live hosts, nuclei, findings
├── phase2-scan/         # Nmap XML, ffuf, nikto, findings
├── phase3-vuln/         # SQLi, LFI/XSS/SSRF PoCs + findings
├── phase4-exploit/      # PoC artifacts, banner verification
├── report.html          # HTML report (exec + PoC cards)
├── report.md            # Full technical Markdown report
├── exec-summary.md      # Leadership summary
├── findings-merged.json # Machine-readable findings
├── findings.csv         # CSV for spreadsheets
├── findings.sarif       # SARIF for CI/CD
└── poc-full/            # Per-finding PoC .txt artifacts
```

---

## 🎯 PoC Format Example

```
═══════════════════════════════════════════════════════════════
  SQL Injection on 'id' — https://target.com:4280/page
═══════════════════════════════════════════════════════════════

Request:
  GET /page?id=1'+AND+1=1-- HTTP/1.1
  Host: target.com:4280

Response:
  HTTP/1.1 200 OK
  [Page content with true condition]

Severity: Critical (CVSS 9.8)
Remediation: Use parameterized queries / prepared statements.
═══════════════════════════════════════════════════════════════
```

---

## 🔒 Safety Rules

| Rule | Description |
|------|-------------|
| ⚠️ Authorization | Only run against authorized targets |
| 📖 Read-only | Default mode, use `--no-exploit` |
| 🚫 No Destructive | No DoS, no data destruction |
| ⏱️ Timeouts | All probes use short timeouts |
| 🔐 Safe SQLi | `--batch` mode, limited level/risk |

---

## 📚 CLI Reference

```bash
python3 pentx.py <target> [output] [options]

Options:
  --phase N           Run single phase (1-5)
  --no-exploit        Skip Phase 4 (exploitation)
  --fast              Skip nmap + nuclei, fast scan
  --skip-nmap         Skip nmap scan
  --skip-nuclei       Skip nuclei scan
  --target-port N     Override target port
  --timeout N         Per-phase timeout (default: 300s)
  --check             Check tool availability
  --report <dir>      Regenerate report from output dir
  --tools <cmd>       Tool manager: status|install|list|auto
  --owscan <url>      Run owscan standalone
```

---

## 🏆 Sponsored By

<div align="center">

| Sponsor | Type |
|:-------:|:----:|
| ![Termux](https://img.shields.io/badge/Termux-Community-blue) | Community |
| ![Onex](https://img.shields.io/badge/Onex-Tools-green) | Tool Provider |
| ![Gameye98](https://img.shields.io/badge/Gameye98-Scanner-orange) | Scanner Dev |

**Support Pentx** — [GitHub Sponsors](https://github.com/sponsors/jackind424) | [PayPal](https://paypal.me/jackind424)

</div>

---

## 🙏 Credits

| Project | Description | Link |
|---------|-------------|------|
| **onex** | Kali hacking tools installer | [jackind424/onex](https://github.com/jackind424/onex) |
| **owscan** | Web vulnerability scanner | [gameye98/owscan](https://github.com/gameye98/owscan) |
| **nuclei** | Template-based scanner | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) |
| **sqlmap** | SQLi automation | [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap) |
| **ffuf** | Web fuzzer | [ffuf/ffuf](https://github.com/ffuf/ffuf) |

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">

**Made with ❤️ by [yashas-13](https://github.com/yashas-13)**

[![GitHub](https://img.shields.io/badge/GitHub-Profile-181717?style=for-the-badge&logo=github)](https://github.com/yashas-13)
[![Telegram](https://img.shields.io/badge/Telegram-Contact-blue?style=for-the-badge&logo=telegram)](https://t.me/jackind424)

</div>
