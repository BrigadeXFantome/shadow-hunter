# Pentx Tool Matrix — Multi-Capability & Accuracy Strategy

Pentx prioritizes tools that (a) cover several testing capabilities in one pass and
(b) produce low-false-positive, verifiable output. Every "Confirmed" finding in the
report MUST be backed by a working Proof-of-Concept (raw request + response).

## Selection principle
- **Multi-capability first:** prefer a tool that does recon+enum+vuln in one run
  (e.g. `nmap` with NSE, `nuclei` templates, `httpx` probing) over single-purpose ones.
- **Accuracy via correlation:** when two independent tools agree, mark `Confirmed`.
  When only one flags it, mark `Potential` until a manual PoC confirms.
- **Fallback, not replacement:** if a primary tool is missing, use the bundled Python
  fallback (slower/less capable but accurate) so a phase never silently skips.

## Tools used by Pentx (available in this environment)

| Tool | Capabilities (multi) | Accuracy notes | Phase |
|------|----------------------|----------------|-------|
| `nmap` | Host discovery, port scan, service/version (-sV), OS (-O), NSE scripts (vuln/auth/discovery/exploit), UDP | Industry standard, very low FP when NSE used; correlate `-sV` with banner | 2,4 |
| `nuclei` | 1000s of templates: CVEs, web vulns, misconfig, exposures, tech detection, secrets, subdomain takeover | Template-based matching = high precision; tune `-severity` & `-templates` | 1,3,4 |
| `httpx` | Probing, tech stack (-tech-detect), server banner, TLS/chain grab, title, favicon hash, headers | Fast, deterministic; great for accurate asset inventory | 1,2 |
| `sqlmap` | SQLi detection + exploitation, DB fingerprint, data dump, OS-shell (opt-in) | Deep verification = accurate SQLi; always `--batch` + `--level/--risk` | 3,4 |
| `ffuf` | Directory/file fuzzing, virtual-host discovery, parameter fuzzing, POST/GET | Wordlist-driven, fast; filter by status/size to cut FP | 2,3 |
| `nikto` | Web server misconfig, outdated components, dangerous files, XSS/SQLi probes | Broad but noisy; treat as `Potential`, confirm via PoC | 3 |
| `amass` + `subfinder` | Passive + active subdomain enumeration, related infra | Two sources cross-checked for accuracy | 1 |
| `curl` / `python3+requests` | Manual request crafting, header/SSL inspection, PoC replay, custom probes | Authoritative for PoC; always used to verify a finding | 3,4 |
| `nc` (netcat) | Raw TCP/UDP handshakes, banner grab, protocol probing | Low-level verification of service identity | 2,4 |

## Bundled Python fallbacks (`scripts/lib/pentx_common.py`)
Used only when the binary above is absent:
- `port_scan()` — socket-based TCP connect scan (accurate, slow) → replaces `nmap` basics.
- `dir_brute()` — requests-based content discovery (accurate, slow) → replaces `ffuf` basics.
- `http_probe()` / `capture()` — request/response capture used for every PoC.
- `findings store` — JSON accumulator consumed by `report.py`.

## Accuracy controls enforced by the agent
1. Dedup findings by (host, port, vuln-id).
2. `Confirmed` requires either: (2 tools agree) OR (manual PoC with response).
3. Severity from CVSS v3.1 + business context; never guess without evidence.
4. Ports/services re-checked with a second method before exploitation.
5. Report separates `Confirmed` vs `Potential` vs `Informational`.
