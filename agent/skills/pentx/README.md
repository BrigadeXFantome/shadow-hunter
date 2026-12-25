<div align="center">

![Pentx Logo](https://raw.githubusercontent.com/yashas-13/pentx-vapt-skill/main/assets/banner.png)

# 🔥 Pentx — Advanced VAPT Skill

### AI-Powered Penetration Testing Agent for Pi Coding Agent

![License](https://img.shields.io/badge/License-MIT-green.svg)
![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![Phase](https://img.shields.io/badge/Phases-5-orange.svg)
![Tools](https://img.shields.io/badge/Tools-30+-red.svg)
![Status](https://img.shields.io/badge/Status-Active-brightgreen.svg)

**Pentx** is an advanced 5-phase VAPT (Vulnerability Assessment & Penetration Testing) skill that executes penetration testing and produces evidence-backed reports. `Confirmed` findings require a replayable Proof-of-Concept (PoC) artifact; heuristic Phase 4 outputs and findings without valid replayable evidence remain `Suspected`.

[![GitHub Stars](https://img.shields.io/github/stars/yashas-13/pentx-vapt-skill?style=social)](https://github.com/yashas-13/pentx-vapt-skill)
[![GitHub Forks](https://img.shields.io/github/forks/yashas-13/pentx-vapt-skill?style=social)](https://github.com/yashas-13/pentx-vapt-skill)

</div>

> **Status: alpha / Sprints 0–4b, Sprint 5 tasks, C1–C3 runtime lots, and S5 promotion complete; C4 (`pentx command`) implemented on `feat/c4-command-cli`, pending review/merge (2026-12-25).**
> S0 (`a1df4e7`, PR #20) and S3 (`d08bfbd`, PR #40) are on `main` under tags
> `pentx-autonomy-s0` and `pentx-autonomy-s3`; S1 (PR #26) and S2 (PR #27–#32)
> shipped in the S3 milestone. S4a-1 through S4a-3 (event-sourced AssetGraph,
> SQLite snapshots/replay, discovery/correlation ingestion, and mission graph
> lifecycle) are merged into `feat/pentx-autonomy` via PR #44 and #45
> (`545935f`). S4a-4 (versioned noisy-OR confidence, freshness/dedup/conflict
> handling, `min_confidence`, stale facts, and policy/scope/evidence
> invalidation) was merged via PR #46 (`fb3f1e0`). S4a-5 (reproducible 10k/50k
> graph benchmark, ADR-0012 budgets, bounded caches, explicit degraded mode, and
> secret-free atomic exports) was merged via PR #47 (`1816fba`), closing
> Sprint 4a. S4b (dynamic cost, goal selectors, alternatives, and degraded
> planner fallback) was closed via PR #52 (`7f0b983`). Sprints 4a and 4b are
> delivered on the programme branch and are not `main` promotion gates.
> Sprint 5 tasks are complete: S5-1 (local versioned cost models, read-only
> business-impact resolution, optional planner weighting, and rationale v1.2)
> was merged into `feat/s5-business-ux` via PR #54 (`15c7347`); S5-2
> (print-ready executive summary with A4 HTML and Markdown mirror) was merged
> via PR #55 (`f2bb154`). S5-3 (read-only observation service, `pentx observe`
> CLI, and authenticated local loopback dashboard) was merged into
> `feat/s5-business-ux` via PR #56 (`c351543`). S5-4 (canonical autonomy
> modes, hash-bound operator transitions, durable notifications, and
> gate/mission/observation/CLI integration) was merged into
> `feat/s5-business-ux` via PR #57 (`ba21b61`) after green CI; S5-5
> (documentation honesty and release) is `done` (merged into
> `feat/s5-business-ux` via PR #58, `eacdaf8`). C1–C3 are also merged into
> `feat/s5-business-ux` and included in S5: C1 via PR #59 (`206ee69`),
> C2 via PR #60 (`ca83cc1`), and C3 via PR #61 (`63fd5af`) add shared runtime
> contracts, a closed command service with durable leases/audit, an immutable
> module registry, and immutable module bindings, without dynamic loading or
> extra authority. S5 including C1–C3 is promoted to `main` via PR
> [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62) (`66a2416`, tag
> `pentx-autonomy-s5`); the S5 release does not include `pentx command`. C4
> (`pentx command`) is implemented on `feat/c4-command-cli`, rebased on `main`
> and pending review/merge; it adds `list`, `leases`, `lease acquire`, `lease
> release`, and `run branch.resume` with durable leases and hash-chained audit,
> without dynamic loading or extra authority. Post-C4 proposals D1–D6 and
> E1–E4 are proposals only, not committed functionality. The runtime enforces fail-closed scope, signed HMAC-SHA256
> mandates at every gate/mission/CLI decision, approval ledger v2, two-signal
> ephemeral Tier 3 attestation, authoritative destruction profiles, signed
> destruction windows, destructive batches, verified compensation, extended
> branch-local suspension, the authenticated loopback approval API,
> content-addressed evidence, atomic risk budgets, bounded calibration,
> DetectionScore adaptation, branch circuit breaking, canonical action outcomes
> in Mission Control reports, the S4a event-sourced AssetGraph with
> confidence/invalidation and bounded benchmark support, and the S4b dynamic
> cost engine with goal selectors, alternatives, and a budget-safe degraded
> fallback. The target doctrine is specified in [`docs/`](docs/README.md). Start with
> [`docs/plan/README.md`](docs/plan/README.md) for the operator view.

> **Runtime model (2026-12-25):** Pentx runs a single agent on one mission
> branch at a time (`branch_id` defaults to `main`). Branch suspension, risk
> budgets, circuit breaking, and branch-local state are isolation and safety
> controls, not parallel multi-agent or multi-branch orchestration.
> `--swarm` and `--obscura` are unavailable and explicitly rejected with exit
> code 2 (`--swarm is unavailable: the swarm orchestrator module is not
> installed`; `--obscura is unavailable: the obscura wrapper is not
> installed`). C1–C3 are internal runtime foundations; C4 adds the `pentx
> command` operator CLI on `feat/c4-command-cli` (pending review/merge) for the
> closed command service and durable branch leases. The deferred
> scope/traffic-proxy/sandbox/dynamic-tooling/planner-orchestration concepts
> are proposals only. Use the default mission or legacy single-phase runs.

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
│  ✅ OODA Mission        │  Observe → Orient → Decide → Act        │
│  ✅ Human Authority     │  Plan approval + deny/revoke control     │
│  ✅ Durable Sessions    │  List, resume and revisit every mission  │
│  ✅ 5-Phase Engine      │  Recon → Scan → Vuln → Exploit → Report  │
│  ✅ 30+ Tools           │  nmap, nuclei, sqlmap, ffuf, owscan...  │
│  ✅ Auto-Install        │  Missing tools via onex (370+ tools)     │
│  ✅ PoC Capture         │  Replayable artifacts; unverified labels │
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
python3 pentx.py --tools auto

# Or manually check
bash tools_check.sh
```

### 2. Run Default Mission

```bash
# First time: create or rotate the signing key, then build the mandate
python3 pentx.py mandate init
python3 pentx.py mandate create --interactive
# Non-interactive equivalent: python3 pentx.py mandate create --answers-file answers.json
python3 pentx.py mandate status

# Run with the signed mandate (default ~/.pentx/mandate.json)
python3 pentx.py https://target.com:4280/
```

**Target doctrine:** a signed mandate is required, with explicit scope roots,
tier limits, budget, expiry, nonce, and policy hash. Co-Pilot is the default:
the agent executes tactically and suspends the affected branch on scope
extension, tier increase, 80% budget, destructive batch, or mandate/policy
change. Auto-Pilot is opt-in and still stops at 100% budget and on integrity
errors. A plan approval is a strategic decision, not blanket authorization.

In a TTY, Pentx offers the interactive mandate wizard when the default mandate
is missing and initializes the signing key if you accept. Non-interactive runs
without a mandate stop with `awaiting_mandate` and the command to run.
`--gate-absent` is the only explicit absence mode (mutually exclusive with
`--mandate`, audited as `GateAbsent`); there is no silent legacy fallback.
`--autonomy assisted|full` remains a legacy workflow alias for plan approval,
not an authorization bypass: scope, expiry, mandate, approval consumption, and
ledger integrity are always enforced. Tier 3 requires two ephemeral signals or a
signed window; `--approve-plan` or `--override` alone is not enough.

On target resistance (WAF, 403/429/503, auth challenge, latency), reduce the
rate, publish the resistance signal, and re-plan according to the risk budget.
Do not retry blindly.

Planning is deterministic: technique cards map each action to its phase,
priority, required signals and coverage domain, while the target profile and
coverage matrix decide what remains applicable. Profile or policy exclusions
are recorded as `not_applicable` rather than silently losing coverage.

Default session artifacts:

```text
output/sessions/<session-id>/
├── session.json
├── mission/{state.json,execution.json,summary.md,approvals.jsonl}
├── mission/{target-profile.json,coverage.json}
├── gate-audit.jsonl
├── report.md
├── report.html
├── exec-summary.html
├── exec-summary.md
├── findings-merged.json
├── findings.csv
└── findings.sarif
```

Sessions are durable and easy to revisit:

```bash
python3 pentx.py --list-sessions
python3 pentx.py https://target.com --session last
python3 pentx.py https://target.com --session <id-or-prefix>
python3 pentx.py https://target.com --fresh
```

`--session-root DIR` changes the registry location (default:
`OUTPUT/sessions`). `--session-name NAME` gives a new session a human-readable
label. Without `--session`, Pentx resumes the matching session (same target and
goal) or the legacy `output/session.json` / `output/mission/state.json`
workspace.

Use `--max-iterations N` to bound the OODA loop and
`--super-audit --operator-scope example.com` for explicit-scope review.

Or use the loopback HTTP approval API from another terminal:

```bash
python3 approval_server.py \
  --ledger output/sessions/<session-id>/mission/approvals.jsonl

python3 approval_cli.py list --status pending
python3 approval_cli.py confirm <APPROVAL_ID> --reason "validated scope"
python3 approval_cli.py get <APPROVAL_ID>
python3 approval_cli.py deny <APPROVAL_ID> --reason "not authorized"
python3 approval_cli.py revoke <APPROVAL_ID> --reason "scope changed"
```

The API binds to loopback only (`127.0.0.1` by default; `localhost` and `::1`
are accepted) and requires `Authorization: Bearer <token>` for approval reads
and mutations. The token lives at `~/.pentx/token` with `0600` permissions;
create or rotate it with:

```bash
python3 pentx.py auth init
python3 pentx.py auth init --rotate
```

Never put the token in an environment variable, URL, or log. If it is missing,
the CLI prints the exact `pentx auth init` command to run. `--operator` sets the
actor name. Endpoints: `GET /v1/health` (public liveness),
`GET /v1/approvals`, `GET /v1/approvals/{id}`,
`POST /v1/approvals/{id}/decision`, `POST /v1/approvals/{id}/revoke`.
A rate limit is applied. Expiry, replay, revocation, binding mismatches and
ledger-chain integrity are enforced fail-closed at the API and gate. The
approval ledger is versioned (`schema_version: 2`) with canonical `issued_at`,
`use_limit`, `used_count`, `decision`, and `revoked_at` fields; v1 ledgers are
rejected until explicitly migrated with `lib.approvals.migrate_v1_to_v2`.

The mandate signing key lives at `~/.pentx/mandate.key` with `0600` permissions
and is created or rotated without ever printing the key:

```bash
python3 pentx.py mandate init
python3 pentx.py mandate init --rotate
```

The mandate is enforced at every gate/mission/CLI decision. Create it
interactively (four-phase questionnaire with summary sheet) or from an answers
JSON file, then inspect or adapt it:

```bash
python3 pentx.py mandate create --interactive
python3 pentx.py mandate create --answers-file answers.json
python3 pentx.py mandate status
python3 pentx.py mandate amendments --status proposed
python3 pentx.py mandate propose-extension api.example.com \
  --justification "discovered during mission"
python3 pentx.py mandate propose-tier 3 --justification "validated need"
python3 pentx.py mandate propose-budget --requests 800 --justification "longer recon"
python3 pentx.py mandate propose-exclude old.example.com \
  --justification "out of scope after change"
python3 pentx.py mandate approve <AMENDMENT_ID>
python3 pentx.py mandate reject <AMENDMENT_ID> --reason "not justified"
python3 pentx.py mandate history
```

Pending proposals live in a `0600` sidecar `<mandate>.amendments.json`. Applying
an amendment re-signs the mandate with a fresh nonce and appends the decision
and diff to the signed `amendments` history. Co-Pilot requires operator approval.
Auto-Pilot may auto-apply only the bounded cases enabled by
`autonomy.auto_approval`: in-root scope extensions, tier escalation within 0-3,
and budget increases up to 20 %. Exclusions and out-of-root additions always
require the operator.

Start the mission with `--wait-approval --approval-timeout 600` to resume
automatically after the API decision. Without `--wait-approval`, decide through
the API then resume with the explicit approval ID:

```bash
python3 pentx.py https://target.com --approval-id <APPROVAL_ID>
```

`--approval-id` checks that the ID matches `state.pending_approval_id`, that the
approval is approved, and that it matches the pending plan or action, target and
mission. Pending, denied and revoked approvals are rejected.

### 3. Choose an Operational Goal

```bash
python3 pentx.py https://target.com --goal RECON
python3 pentx.py https://target.com --goal FOOTHOLD --approve-plan
python3 pentx.py https://target.com --goal FOOTHOLD --autonomy full
```

`RECON` is the default. **Current runtime:** scope is fail-closed (active roots
only; CNAME/CDN vhost with pinned addresses; metadata/link-local/loopback
excluded). A signed mandate is required; `--operator-scope` may narrow or clarify
it, not broaden it. Tier 3/destructive classes require two ephemeral signals or
a signed window plus compensation; `--approve-plan` or `--override` alone is not
enough. `--no-exploit` and `--safe-mode` still apply; in safe mode an active
action is routed to the human instead of being silently refused.

### 4. Skill Packs

The `core` pack is always active. Additional packs register executable
technique actions that are filtered by the inferred target profile. When a pack
action is applicable, the generic core phase skips overlapping checks to avoid
duplicate probes; every technique remains visible in the coverage matrix.

```bash
python3 pentx.py https://target.com --skill-pack web
python3 pentx.py https://target.com --skill-pack web --skill-pack api
python3 pentx.py https://target.com --skill-pack all
python3 pentx.py --list-skill-packs
```

Available packs:

| Pack | Executable techniques |
|---|---|
| `web` | HTTP surface, TLS posture, authentication flow |
| `api` | API schema discovery, API authorization |
| `cloud` | Cloud metadata, cloud storage exposure |
| `infrastructure` | Network services, remote access |

Active packs are persisted in the mission state and shown in `summary.md`.

### 5. Legacy Single-Phase Mode

```bash
python3 pentx.py https://target.com --phase 1   # Recon only
python3 pentx.py https://target.com --phase 3   # Vuln assessment
python3 pentx.py https://target.com --phase 5   # Report only
python3 pentx.py https://target.com --legacy-pipeline
```

### 6. Fast Mode

```bash
python3 pentx.py https://target.com --fast       # Skip nmap + nuclei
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
# Check tool status (or use the direct form: python3 lib/tool_manager.py status)
python3 pentx.py --tools status

# Auto-install all missing tools (direct: python3 lib/tool_manager.py auto)
python3 pentx.py --tools auto

# Install specific tool
python3 pentx.py --tools install nikto

# List all 370+ tools
python3 pentx.py --tools list
```

Tool installation succeeds only when the binary is available in `PATH`; a zero
onex exit code alone is not reported as success.

### owscan Web Scanner

```bash
# Run owscan standalone
php tools/owscan/owscan.php -u https://target.com:4280/

# Via wrapper (auto-parses to pentx format)
python3 lib/owscan_wrapper.py https://target.com:4280/ output/owscan
```

---

## 🧪 Planner Benchmark

Run the deterministic offline benchmark to compare phase-order planning with
coverage-aware routing:

```bash
cd scripts
python3 benchmark_planner.py
python3 benchmark_planner.py --json --output /tmp/pentx-benchmark.json
```

The benchmark uses synthetic targets and findings only. It reports redundant
covered actions, terminal completion, and coverage per scenario without making
network requests.

Every mission also records its OODA decisions in `mission/trace.jsonl`. Replay
a recorded trace to compare the current planner with the real decisions:

```bash
python3 benchmark_planner.py --trace output/sessions/<session-id>
python3 benchmark_planner.py --trace output/sessions/<session-id>/mission/trace.jsonl --json
python3 benchmark_planner.py --trace output/sessions/<session-id> --variants coverage,linear
```

The replay report shows recorded versus replayed actions, match rate, coverage
and execution result per iteration. It works offline and supports the built-in
skill packs.

Use `--variants` to compare planner variants against the same trace. `coverage`
is the default coverage-aware planner; `linear` replays the phase-ordered
planner without profile or coverage context. The comparison report shows each
variant's planned action per iteration (match/mismatch), action sequence, match
rate, coverage, terminal status and replay errors.

Use `--packs` to compare skill-pack profiles on the same trace (pack ablation):

```bash
python3 benchmark_planner.py --trace output/sessions/<session-id> --packs recorded,core,web
python3 benchmark_planner.py --trace output/sessions/<session-id> --variants coverage,linear --packs recorded,core
```

`recorded` replays with the packs from the trace header, `all` uses every
built-in pack, and other profiles are pack names or `+` combinations such as
`core+web`. When both options are set, each planner variant is crossed with
each pack profile. Recorded actions missing from a profile's registry appear as
explicit replay errors.

---

## 📁 Output Structure

Default mission mode writes to a durable session workspace:

```
output/sessions/<session-id>/
├── session.json         # durable session manifest (resume/list)
├── mission/
│   ├── state.json       # resumable mission state, active skill packs and coverage
│   ├── execution.json   # human authorization + execution summary
│   ├── target-profile.json # inferred services, technologies and capabilities
│   ├── coverage.json    # per-domain technique coverage and blockers
│   ├── trace.jsonl      # append-only OODA decision and result trace
│   ├── summary.md       # session, scope, profile, coverage, gate decisions, OODA timeline
│   └── approvals.jsonl  # append-only human decision journal
├── gate-audit.jsonl     # risk-gate audit trail
├── phase1-recon/        # recon assets, live hosts, nuclei, findings
├── phase2-scan/         # nmap XML, ffuf, nikto, findings
├── phase3-vuln/         # SQLi, LFI/XSS/SSRF PoCs + findings
├── phase4-exploit/      # Captured PoC artifacts, heuristic JSON, banner checks
├── report.html          # HTML report (exec + PoC cards)
├── report.md            # Full technical Markdown report
├── exec-summary.md      # Print-ready leadership summary (Markdown mirror)
├── exec-summary.html    # Print-ready A4 executive summary
├── findings-merged.json # Machine-readable findings
├── findings.csv         # CSV for spreadsheets
├── findings.sarif       # SARIF for CI/CD
└── poc-full/            # PoC .txt files only for captured request/response
```

Legacy single-phase runs (`--phase`, `--legacy-pipeline`) keep writing directly
to `output/` and do not create a session manifest. `--swarm` and `--obscura`
are rejected with exit code 2 and are not runnable: the swarm orchestrator
module and obscura wrapper are not installed.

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
| 🧑 Human Authority | Signed mandate required; plan approval is strategic, not blanket authorization; deny/revoke always stops |
| 🚫 No unauthorized destructive | Tier 3 requires two ephemeral signals or a signed window plus verified compensation; no autonomous DoS or supply-chain action |
| ⏱️ Timeouts | All probes use short timeouts |
| 🔐 Safe SQLi | `--batch` mode, limited level/risk |

---

## 📚 CLI Reference

```bash
python3 pentx.py <target> [output] [options]

Options:
  --goal GOAL         Operational goal (default: RECON)
  --mandate PATH      Signed mandate JSON (default: ~/.pentx/mandate.json)
  --mandate-key PATH  Mandate signing key (default: ~/.pentx/mandate.key)
  --gate-absent       Explicitly declare the mandate gate absent (audited, mutually exclusive with --mandate)
  --phase N           Run single legacy phase (1-5)
  --legacy-pipeline   Use the legacy linear pipeline
  --fresh             Start a new mission/session instead of resuming
  --session ID        Resume a session id, prefix, path, or 'last'
  --session-name NAME Human-readable name for a new session
  --session-root DIR  Session registry root (default: OUTPUT/sessions)
  --list-sessions     List durable sessions and exit
  --max-iterations N  OODA iteration limit (default: 5)
  --stop-after-no-new N Mission: stop after N iterations without new findings (default: 2)
  --mission-budget N  Mission time budget in seconds (default: 1800)
  --super-audit       Require explicit --operator-scope
  --exclude HOST      Quarantine a host or domain (repeatable)
  --data-policy POLICY Mission data handling: canary (default) or controlled_exfil
  --gate-policy PATH  Gate policy JSON path
  --gate-log PATH     Gate audit log path
  --autonomy LEVEL    Legacy workflow alias: assisted (default) or full; never bypasses mandate
  --autonomous        Legacy profile step-up toggle (not an autonomy level)
  --skill-pack PACK   Activate a technique pack (repeatable): web, api, cloud, infrastructure, all
  --list-skill-packs  List available technique packs and exit
  --approve-plan      Approve the mission plan non-interactively
  --approve-action A  Pre-approve one action (repeatable)
  --wait-approval     Wait for an external approval decision
  --approval-timeout N  Approval wait timeout (default: 300s)
  --approval-id ID    Resume with a specific approved approval ID
  --override A        Legacy flag: hard-deny actions remain denied (ADR-0004)
  --override-reason T Justification for --override
  --override-expires T Override expiry, e.g. 30m
  --no-exploit        Skip exploitation
  --safe-mode         Route active actions to a human decision
  --fast              Skip nmap + nuclei, fast scan
  --skip-nmap         Skip nmap scan
  --skip-nuclei       Skip nuclei scan
  --target-port N     Override target port
  --timeout N         Per-phase timeout (default: 300s)
  --check             Check tool availability
  --report <dir>      Regenerate report from output dir
  --tools CMD [ARGS]  Tool manager: status|install <tool>|list|auto (same as lib/tool_manager.py)
  --owscan <url>      Run owscan standalone

Auth commands:
  python3 pentx.py auth init [--rotate]

Mandate commands:
  python3 pentx.py mandate init [--rotate]
  python3 pentx.py mandate create --interactive | --answers-file FILE
  python3 pentx.py mandate status
  python3 pentx.py mandate amendments [--status proposed|approved|rejected|applied]
  python3 pentx.py mandate history
  python3 pentx.py mandate approve <AMENDMENT_ID> [--reason TEXT]
  python3 pentx.py mandate reject <AMENDMENT_ID> --reason TEXT
  python3 pentx.py mandate propose-extension VALUE [--mode MODE] [--ephemeral] --justification TEXT
  python3 pentx.py mandate propose-tier MAX_TIER --justification TEXT
  python3 pentx.py mandate propose-budget [--requests N] [--concurrency N] [--detection-score-max F] --justification TEXT
  python3 pentx.py mandate propose-exclude VALUE --justification TEXT [--reason TEXT]
  python3 pentx.py mandate window issue --mandate-file PATH --theme THEME --target TARGET --action ACTION --ttl TTL
  python3 pentx.py mandate window status [WINDOW_ID]
  python3 pentx.py mandate window revoke WINDOW_ID --reason TEXT
```

`--autonomous` is a legacy profile step-up toggle; it is not an autonomy level.
`--autonomy assisted|full` is a **legacy workflow alias** for plan approval, not
an authorization bypass. The mandate is always enforced; Co-Pilot (default) and
Auto-Pilot (opt-in) behavior and dynamic amendment auto-approval live in the
signed mandate's `autonomy` section, bounded by scope, tier, budget, and expiry.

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
