# pentest-pi

Isolated pentest-focused **pi** coding agent — an autonomous, tool-capable agent for authorized security testing and general engineering on device.

**Origin**: cloned from `~/.pi` (oh-my-pi base). Fully isolated via `PI_CODING_AGENT_DIR`. Does not touch `~/.pi`.

---

## Quick Install (fresh Termux)

```bash
bash <(curl -sL https://raw.githubusercontent.com/yashas-13/pentest-pi/main/install.sh)
```
One line — installs system packages (nmap/nuclei/httpx/sqlmap/ffuf/php…), pi + Python deps, clones repo, writes launcher, fetches nuclei templates.

## Manual Install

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
Requires: `pi` (earendil/works pi-coding-agent) + Node.js. Or run `bash install.sh` to skip all manual steps.


## Run

```bash
pentest-pi                          # interactive (autonomous, tools: read/bash/edit/write/grep/find/ls)
pentest-pi --print "your task"      # non-interactive autonomous run
pentest-pi --help
```

### Verify autonomy

```bash
mkdir -p "$PREFIX/tmp/probe" && echo secret > "$PREFIX/tmp/probe/token.txt"
F="$PREFIX/tmp/probe"
pentest-pi --print "Read $F/token.txt, sha256 it, write hash to $F/result.txt, report hash."
# expect: read -> hash -> write -> report, no prompts
rm -rf "$PREFIX/tmp/probe"
```

---

## Agent Stack

| Layer | What | Where |
|-------|------|-------|
| Orchestrator | `pentest-pi` (sisyphus template) | `pentest-pi.jsonc` |
| Agents (internal) | oracle (arch), librarian (research), explore (code-nav), sisyphus-junior, metis (planner), momus (QA), multimodal-looker, **pentx** | `pentest-pi.jsonc#agents` |
| Providers/Models | 9router (local 9router http://localhost:20128), Anthropic Claude | `agent/settings.json`, `agent/models.json`, `agent/models-store.json` |
| Extensions (npm) | oh-my-pi (orchestrator), pi-9router-ext (9router provider) | `agent/extensions/`, `agent/npm/package.json` |
| Extensions (local) | acp-subagent, video-analyzer, call_vision, extract_frames, silence_trimmer | `agent/extensions/` |
| Tools (built-in) | read, bash, edit, write + greps (grep/find/ls if enabled) | pi runtime |
| Utility scripts | terminal_recorder, youtube_uploader, demo_recording_generator, shorts_9router_install | `agent/` |

### Core skill: pentx

`agent/skills/pentx` — **5-phase VAPT engine**. Only run against authorized targets.

| Phase | What | Tools / Fallback |
|-------|------|------------------|
| 1 Recon | subdomain enum + live probe + quick nuclei | amass/subfinder, httpx, nuclei |
| 2 Deep Scan | version + NSE vuln scripts + dir fuzz + nikto | nmap, ffuf, nikto (python fallbacks) |
| 3 Vuln Assessment | SQLi/LFI/XSS/SSRF/head/TLS probes + PoCs | sqlmap, python probes |
| 4 Exploitation (safe) | reversible validation, PoC artifacts per finding | sqlmap, auth checks |
| 5 Reporting | merge/dedup -> HTML + Markdown + exec summary + JSONL + PoC/*.txt | report_gen |

Accuracy: two-source confirmation (≥2 tools or PoC required for Confirmed), CVSS scoring, dedup. Quick start at `agent/skills/pentx/SKILL.md`.

---

## Use Cases

### Authorized VAPT

```bash
cd ~/.pentest-pi/agent/skills/pentx/scripts
bash tools_check.sh                  # check deps
python3 lib/tool_manager.py auto     # install missing tools via onex (nikto/amass/subfinder...)
python3 pentx.py https://target:4280           # full 5 phases -> output/report.html etc.
python3 pentx.py https://target --phase 1      # recon only
python3 pentx.py https://target --no-exploit   # read-only (skip Phase 4)
python3 pentx.py --help             # options (fast, per-phase, custom output dir)
```

Outputs in `output/`: `phase*/`, `report.html`, `report.md`, `exec-summary.md`, `findings-merged.json`, `poc-full/`.

### Autonomous bug triage

```bash
pentest-pi --print "Run Phase 2 scan against http://172.18.0.2:3000, summarize live hosts and NSE vulns."
```

### General engineering (same agent, same tools)

```bash
pentest-pi --print "Refactor agent/extensions/acp-subagent.ts — remove duplicate helper"
pentest-pi --print "Analyze this video /sdcard/cap.mp4 and extract key frames"
```

### Batch / CI (non-interactive, JSON/log)

```bash
pentest-pi --print "Run pentx full pipeline on https://target" 2>&1 | tee run.log
```

---

## Capabilities at a glance

- **Autonomous tool loop** in non-interactive mode — read/bash/edit/write, finishes end-to-end without prompts (verified: read->hash->write->report).
- **Research delegation** — oracle/librarian/explore for codebase navigation, docs lookup, external search.
- **Non-destructive testing** by default — short timeouts, `--no-exploit`, read-only phases; destructive tests only with explicit authorization & rules of engagement.
- **Evidence-backed findings** — PoC required for Confirmed, two-source rule, CWE+CVSS+remediation per finding.
- **Full pi parity** from the donor `~/.pi` — models, MCP/9router, extensions, theme/skills framework aligned.

---

## Files

```
~/.pentest-pi/
├── pentest-pi.jsonc         # orchestrator + agents (+ pentx)
├── agent/
│   ├── settings.json        # packages (oh-my-pi, pi-9router-ext), provider, theme
│   ├── models*.json         # available models (9router, anthropic)
│   ├── extensions/          # local TypeScript/Python extensions
│   ├── npm/package.json     # npm deps (oh-my-pi, pi-9router-ext)
│   └── skills/pentx/        # full pentx SKILL + scripts/tools
├── .gitignore               # excludes sessions, tmp, auth, node_modules etc.
└── README.md                # this file
```

Ignored (never committed): `agent/auth.json`, `agent/trust.json`, `agent/sessions/`, `agent/tmp/`, `agent/npm/node_modules/`, `__pycache__/`, `*.pyc`.

---

## Known launcher note

On Android/Termux where `/usr/bin/env` not in `/usr`, `pentest-pi` wraps `node …/dist/cli.js` via bash shim; do not replace it with an ESM import wrapper (module resolution breaks). See `docs/launcher.md` for details.

## Safety

Authorized targets only. Record scope + written authorization + rules of engagement + safe-word before Phase 1. Pentx refuses Phase 2+ without them.
