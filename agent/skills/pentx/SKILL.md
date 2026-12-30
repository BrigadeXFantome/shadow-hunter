---
name: pentx
description: Advanced 5-phase VAPT (Vulnerability Assessment & Penetration Testing) agent that uses advanced web-app and server pentest tools (nmap, nuclei, sqlmap, httpx, ffuf, nikto, amass) to perform recon, scanning, vuln assessment, exploitation with captured PoC evidence, and reporting. Produces evidence-backed reports: Confirmed findings require a replayable proof-of-concept artifact; heuristic Phase 4 outputs remain Suspected. Only run against authorized targets.
compatibility: Requires python3 with requests+beautifulsoup4. Works best with nmap nuclei httpx sqlmap ffuf nikto amass subfinder installed.
metadata:
  phases: "5"
  category: "security/vapt"
  output_format: "html+markdown+json"
---

# Pentx — Advanced VAPT Agent

> **PENTX AUTONOMY DOCTRINE (V1.0, normative).** The target model is Co-Pilot by
> default, signed mandate at every gate, fail-closed scope, two-signal ephemeral
> Tier 3 or signed window, dynamic risk budget, and `Confirmed` only with a
> replayable artifact. Sprints 0–5, C1–C4, D1, D2, D4, and D6 are complete; D3a–D3d are merged, with D3b/D3d closed and D3c progressive reintegration complete (`owscan_wrapper.py` merged PR #83, `tool_manager.py` merged PR #84 `61b8834`, `pentx_common.py` merged PR #85 `32f3015`, `phase_scan.py` merged PR #86 `03f2fd7`, `phase_recon.py` merged PR #87 `7485490`, `phase_exploit.py` merged PR #88 `f3bdc93`, final `phase_vuln.py` pending review): S0 (PR #20) and
> S3 (PR #40, `d08bfbd`) are on `main` under tags `pentx-autonomy-s0` and
> `pentx-autonomy-s3`; S1 (PR #26) and S2 (PR #27–#32) shipped in the S3
> milestone; S4a/S4b were delivered via PR #44–#52. S5 tasks and C1–C3 were
> delivered via PR #54–#61 and promoted to `main` via PR
> [#62](https://github.com/BrigadeXFantome/shadow-hunter/pull/62) (`66a2416`,
> tag `pentx-autonomy-s5`). C4 (`pentx command`) is merged into `main` via PR
> #63 (`44c34cb`): it adds `list`, `leases`, `lease acquire`, `lease release`,
> and `run branch.resume` with durable leases and hash-chained audit, without
> dynamic loading or extra authority. D4 (benchmark stability and graph
> snapshot performance) is merged into `main` via PR #64 (`1819bca`): 20
> measured samples / 2 warm-ups by default, CI JSON assertions, and
> validation-preserving snapshot fast paths. D6 (documentation drift guardrail)
> is merged via PR #65 (`c8c7869`) and adds
> `scripts/tests/test_docs_consistency.py` and PR-template claim checks. D1
> (bounded compensation runner and controller wiring, ADR-0014) is complete:
> D1a is merged via PR #66 (`517f34b`), D1b is merged via PR #67
> (`9f55d68`), D1 closeout via PR #68 (`006f83b`), and D2a (ADR-0015,
> docs-only) via PR #69 (`7746dad`). D2b-1 (runtime `StorageRetentionConfig`
> with sources, hash-chained `mission/retention.jsonl` ledger, SQLite snapshot
> v2 with explicit migration/`.v1.bak`, checkpointed graph compaction with
> immutable archives) is merged into `main` via PR #70 (`3e5eba3`). D2b-2 (ops
> rotation, evidence pruning, `pentx storage status|compact|prune` CLI) is
> merged into `main` via PR #71 (`4136d0a`, squash of `0e72d13` + `1b400a3`;
> 1280 tests, 87.6% coverage, CI 7/7 green). D2 is complete; D2c (generic
> rotation of other audit chains) is deferred. Planner benchmark passes; graph
> benchmark remains pending clean-device confirmation under thermal throttling.
> D3 is validated and split into D3a–D3d: D3a (docs-only audit/contract in
> [`docs/dev/legacy-wrapper-harness.md`](docs/dev/legacy-wrapper-harness.md))
> is merged via PR #73 (`ad35433`); D3b (hermetic harness and baseline in
> [`docs/dev/d3b-coverage-baseline.md`](docs/dev/d3b-coverage-baseline.md)) is
> merged via PR #74 (`239320e`); D3c (dedicated coverage job/report in
> [`docs/dev/d3c-coverage-report.md`](docs/dev/d3c-coverage-report.md)) is
> merged via PR #75 (`ba699e2`), with progressive reintegration in separate
> changes (`owscan_wrapper.py` merged via PR #83 `0a31a83`, `tool_manager.py`
> merged via PR #84 `61b8834`, `pentx_common.py` merged via PR #85 `32f3015`,
> `phase_scan.py` merged via PR #86 `03f2fd7`, `phase_recon.py` merged via PR #87 `7485490`, `phase_exploit.py` merged via PR #88 `f3bdc93`, final `phase_vuln.py` pending review); D3d (opt-in
> loopback lab, short
> smoke, 4-hour soak, and manual runbook in
> [`docs/dev/d3d-validation-runbook.md`](docs/dev/d3d-validation-runbook.md))
> is merged via PR #76 (`3414ded`; 17 D3d tests, 1330 tests OK at merge). Four
> pre-existing D3b defects are fixed by PR #77 (`4a93593`, raw HTTP,
> `--skip-nuclei`, opt-in `--offline`/`--loopback-only` network isolation),
> PR #79 (`3a41b15`, gate profile before runtime profile), PR #80 (`78c80e8`,
> nmap XML `portid`), and PR #81 (`b865414`, guarded BeautifulSoup import with
> CSRF protection). PR #78 (`4ef177e`) adds opt-in quasi-real loopback
> validation (`scripts/quasi_real_validation.py --opt-in` or
> `PENTX_QUASI_REAL_OPT_IN=1`), disabled by default, with an internal loopback
> guard and redacted JSON report; `--loopback-only` remains the separate
> opt-in `pentx.py` network-isolation mode from PR #77. D3b and D3d are closed;
> D3c is closed with all seven legacy modules reintegrated, and the final
> `phase_vuln.py` change is pending review. D4 is merged via PR #64 (`1819bca`)
> and is no longer a proposal; D5 and E1–E4 remain proposals only, not committed
> functionality. `main` is at `f3bdc93`
> (updated 2026-12-28).
> The signed mandate is enforced at runtime: missing mandates stop in `awaiting_mandate`, legacy bypasses are
> removed, and `--gate-absent` is the only explicit audited absence mode.
> Destruction profiles, signed windows, destructive batches, verified
> compensation, and branch-local suspension are enforced. The CLI still accepts
> legacy `assisted`/`full` workflow aliases, but a plan approval is **not**
> blanket authorization.
> Where this file conflicts with `docs/adr/` or `docs/VISION.md`, the
> ADRs/vision win. See `docs/README.md`.
>
> **Runtime model:** Pentx runs a single agent on one mission branch at a time
> (`branch_id` defaults to `main`). Suspension, budgets, and circuit breaking
> are branch-scoped safety controls, not parallel multi-agent or multi-branch
> orchestration. `--swarm` and `--obscura` are unavailable and rejected with
> exit code 2; only the default mission controller executes.
> C4 provides the `pentx command` operator CLI for the closed command service
> and durable branch leases; the deferred
> scope/traffic-proxy/sandbox/dynamic-tooling/planner-orchestration concepts
> are proposals only.

Pentx is a specialized security-testing skill that executes the **5 phases of
penetration testing** in order and produces a detailed report. A `Confirmed`
finding requires a replayable Proof-of-Concept (PoC) artifact; heuristic
Phase 4 outputs and findings without valid replayable evidence remain
`Suspected`.

Evidence handling is fail-closed (ADR-0016): artifact writes verify every
declared SHA-256 alias against the persisted bytes and reject mismatches; invalid
ingested artifacts stay `Suspected` without repair or raw persistence; unchanged
PoC refreshes preserve timestamps and evidence files, while changed content
refreshes coherent UTC timestamps; `redaction.patterns` covers raw output,
command, and target, and `redaction.applied = false` MUST never be promoted to
`true`.

Finding and evidence provenance is fail-closed under schema v3 (ADR-0017): new
writes with an `engagement_mode` (`client`, `lab`, or `ctf`) MUST use
`schema_version: 3` and carry the same mode on the finding and evidence
artifact; missing, invalid, or conflicting modes and schema versions above `3`
MUST fail closed. Legacy v1/v2 findings remain readable without invented modes
and v2 findings without a mode may remain `Confirmed` when their artifact
validates. Evidence writes, refreshes, and prunes append to the locked,
private, hash-chained `evidence_audit.jsonl` journal (`schema_version: 1`);
raw content, payloads, headers, cookies, tokens, passwords, secrets, and
stdout/stderr MUST NOT be journaled, and a corrupt chain or failed append MUST
block the related evidence mutation. Read-only verification MUST NOT create
`evidence_audit.jsonl` or `mission/retention.jsonl`.

---

## Execution-Centric Mission Mode (default-first)

Target URL and objective are the only inputs. Pentx opens a durable session and
runs an OODA loop: observe findings, orient, choose the next action, execute,
then feed results back.

- **Co-Pilot (default):** execute tactically within the mandate. Suspend the
  affected branch on scope extension, tier increase, 80% budget, destructive
  batch, or mandate/policy change. Other branches continue. Discovered scope
  extensions are proposed to the operator (`pentx mandate approve <id>`).
- **Auto-Pilot (opt-in):** execute within the signed mandate without per-branch
  confirmation; stop at 100% budget and on integrity errors. May auto-apply
  only amendments enabled by signed `autonomy.auto_approval` (in-root scope
  extension, tier 0-3, budget +20 % max); exclusions and out-of-root additions
  still require the operator.
- **Mandate lifecycle:** `pentx mandate init`, `create --interactive` (or
  `--answers-file`), `status`, `amendments`, `history`, `approve`, `reject`, and
  `propose-extension|propose-tier|propose-budget|propose-exclude`. In a TTY,
  running Pentx without a mandate offers the interactive wizard; non-TTY stops
  in `awaiting_mandate` with the actionable command. `--gate-absent` is an
  explicit audited exception (`GateAbsent`) and is mutually exclusive with
  `--mandate`.
- **Legacy aliases:** `--autonomy assisted` and `--autonomy full` remain
  workflow aliases for plan approval, not authorization bypasses.
- The operator owns the mandate and may deny, revoke, or abort. Expiry, scope,
  safe mode, approval use counts, and ledger integrity are **enforced** at the
  gate, not advisory. Hard-deny and Tier 3 classes require the ephemeral
  attestation or signed-window path; `--approve-plan`/`--override` alone does not
  authorize them.

Durable sessions: each mission belongs to a session under
`output/sessions/<id>/`. Use `--list-sessions` to list them, `--session
ID|prefix|path|last` to resume, `--fresh` for a new one, `--session-root DIR`
for a custom registry, and `--session-name NAME` for a readable label. Without
`--session`, Pentx resumes the matching session (same target and goal) or the
legacy `output/session.json` / `output/mission/state.json` workspace.

Pre-approve one action with `--approve-action ACTION` (subject to the mandate,
scope, tier, and budget). On resistance (WAF, 403/429/503, auth challenge,
latency), reduce the rate, publish the resistance signal, and re-plan according
to the risk budget; do not retry blindly.

Technique packs extend the default `core` mission without changing the human
approval model:

```bash
python3 pentx.py https://target.example.com --skill-pack web --skill-pack api
python3 pentx.py --list-skill-packs
```

Available packs are `web`, `api`, `cloud`, `infrastructure`, and `all`. Packs
register executable technique actions; when an action is applicable, the
generic core phase skips its overlapping checks to avoid duplicate probes. The
planner routes through technique cards and records applicable, covered, blocked
and not-applicable techniques in `mission/coverage.json`.

Scope is fail-closed in the runtime: active roots only, CNAME/CDN vhost-only
with pinned addresses, metadata/link-local/loopback excluded.
`--super-audit --operator-scope` may narrow or clarify the signed mandate; it
cannot broaden it. Third-party assets are quarantined.

### External approval API

Approvals can be reviewed over a loopback HTTP API while the mission waits:

```bash
python3 approval_server.py \
  --ledger output/sessions/<session-id>/mission/approvals.jsonl
python3 pentx.py https://target.example.com --wait-approval --approval-timeout 600
```

Endpoints: `GET /v1/health`, `GET /v1/approvals`, `GET /v1/approvals/{id}`,
`POST /v1/approvals/{id}/decision`, `POST /v1/approvals/{id}/revoke`.
The API binds loopback only (`127.0.0.1`, `localhost`, `::1`) and requires a
bearer token stored at `~/.pentx/token` with `0600` permissions. Run
`pentx auth init` if the token is missing. Unauthenticated requests are rejected;
expiry, replay, revocation, and ledger-chain integrity deny the approval. Never
log or expose the token.

Operator commands:

```bash
python3 approval_cli.py list --status pending
python3 approval_cli.py confirm <ID> --reason "..."
python3 approval_cli.py deny <ID> --reason "..."
python3 approval_cli.py revoke <ID> --reason "..."
python3 pentx.py https://target.example.com --approval-id <ID>
```

Storage retention commands (D2b-2):

```bash
python3 pentx.py storage status [--json]
python3 pentx.py storage compact --mission-dir <mission-dir> --confirm [--json]
python3 pentx.py storage prune --mission-dir <mission-dir> --confirm [--json]
```

`status` is read-only and reports every effective threshold/policy with its
`default`/`config`/`env`/`cli` source. `compact` and `prune` require `--confirm`
and audit mutations in `mission/retention.jsonl`. `prune` removes verified
orphan evidence and expired unconsumed proposals; referenced evidence requires
`--include-referenced` and affected `Confirmed` findings are downgraded to
`Suspected`. Ops rotation defaults to 8 MiB segments and 4 retained archives
per log; audit, graph archives, and evidence are never auto-purged.

`--approval-id` verifies the pending plan or action, target and mission, then
resumes. Pending, denied and revoked approvals are rejected.

### Mandate CLI

```bash
python3 pentx.py mandate create --interactive
python3 pentx.py mandate create --answers-file answers.json
python3 pentx.py mandate status
python3 pentx.py mandate amendments --status proposed
python3 pentx.py mandate approve <AMENDMENT_ID>
python3 pentx.py mandate reject <AMENDMENT_ID> --reason "..."
python3 pentx.py mandate propose-extension api.example.com --justification "..."
python3 pentx.py mandate propose-tier 3 --justification "..."
python3 pentx.py mandate propose-budget --requests 500 --justification "..."
python3 pentx.py mandate propose-exclude old.example.com --justification "..."
python3 pentx.py mandate history
```

`create --interactive` runs a four-phase questionnaire and prints a summary
sheet before signing; it initializes the signing key if missing. Proposals are
stored in `<mandate>.amendments.json` (`0600`); applying one re-signs with a
fresh nonce. Mission discoveries produce proposals automatically: Co-Pilot
records them and notifies the operator, Auto-Pilot applies only the bounded
signed auto-approval cases.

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
onex is a package manager for 370+ hacking tools. Use it to install missing pentx tools. The same commands are available through `pentx.py` (`--tools`) or directly through `lib/tool_manager.py`:
```bash
# Check tool status
python3 pentx.py --tools status
# Equivalent direct form: python3 lib/tool_manager.py status

# Auto-install all missing tools
python3 pentx.py --tools auto
# Equivalent direct form: python3 lib/tool_manager.py auto

# Install specific tool
python3 pentx.py --tools install nikto
python3 pentx.py --tools install amass
python3 pentx.py --tools install subfinder

# List all available onex tools
python3 pentx.py --tools list
```
Tool installation succeeds only when the binary is available in `PATH`; a zero
onex exit code alone is not reported as success.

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
python3 pentx.py --tools auto
# Or install specific tools:
# python3 pentx.py --tools install nikto
# python3 pentx.py --tools install amass
```

### 1. Check available tools
```bash
bash tools_check.sh
# Or via Python:
# python3 pentx.py --tools status
```

### 2. Run the default mission
```bash
python3 pentx.py mandate init
python3 pentx.py mandate create --interactive
python3 pentx.py https://target.example.com
```

This runs the OODA mission loop in a durable session and writes to
`output/sessions/<session-id>/`:
- `session.json` — durable session manifest (list/resume)
- `mission/state.json` — resumable mission state, skill packs and coverage
- `mission/execution.json` — human authorization and execution summary
- `mission/target-profile.json` — inferred services, technologies and capabilities
- `mission/coverage.json` — per-domain technique coverage and blockers
- `mission/summary.md` — session, profile, coverage, gate decisions and OODA timeline
- `mission/approvals.jsonl` — append-only human decision journal
- `gate-audit.jsonl` — risk-gate audit trail
- `report.html` — full technical report with detailed PoC cards
- `exec-summary.html` — one-page A4 print-ready executive summary
- `exec-summary.md` — Markdown mirror of the executive summary
- `report.md` — full technical report
- `findings-merged.json` — machine-readable findings
- `findings.csv` — spreadsheet export
- `findings.sarif` — SARIF 2.1.0 export for CI/CD
- `poc-full/*.txt` — individual PoC artifacts

**Current enforcement:** a signed mandate is required and Co-Pilot is the
default. The mandate is verified at every gate/mission/CLI decision. If the default
mandate is missing in a TTY, Pentx offers the interactive wizard; non-TTY runs
stop in `awaiting_mandate` with the command to run. Use `--gate-absent` only for
an explicit, audited exception (label `GateAbsent`, mutually exclusive with
`--mandate`). A plan approval remains a strategic decision, not blanket
authorization. For non-interactive mission runs use `--approve-plan`;
otherwise the mission stops as `awaiting_approval`. List and resume sessions
with `--list-sessions` and `--session last`.

### 3. Single execution engine
The mission controller and `ActionExecutor` are the only execution engine.
`--phase` and `--legacy-pipeline` are rejected, and every run creates a durable
session workspace.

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

### 7. Network isolation modes (opt-in)
```bash
python3 pentx.py https://target.com --offline
python3 pentx.py http://127.0.0.1:8080 --loopback-only
```

`--offline` blocks all network access including loopback and all subprocesses.
`--loopback-only` permits Python networking only to literal loopback hosts
(`localhost`, `127.0.0.0/8`, `::1`), blocks external DNS/connections/redirects,
and blocks all subprocesses. The flags are mutually exclusive and opt-in.

Quasi-real loopback validation (PR #78) is a separate opt-in runner:

```bash
python3 scripts/quasi_real_validation.py --opt-in
PENTX_QUASI_REAL_OPT_IN=1 python3 scripts/quasi_real_validation.py --report /tmp/quasi-real-report.json
```

It is disabled by default, enforces an internal loopback guard, never targets
external hosts, and drives the mission controller through the single
ActionExecutor (`--goal RECON --approve-plan --safe-mode --no-exploit`). It
writes a redacted JSON report and does not accept
`--loopback-only`, which is the `pentx.py` network-isolation flag above.

### 8. Run the planner benchmark
```bash
cd scripts
python3 benchmark_planner.py
python3 benchmark_planner.py --json --output /tmp/pentx-benchmark.json
python3 benchmark_planner.py --trace output/sessions/<session-id>
python3 benchmark_planner.py --trace output/sessions/<session-id> --variants coverage,linear
python3 benchmark_planner.py --trace output/sessions/<session-id> --packs recorded,core,web
```

Offline and deterministic; compares phase order with coverage-aware routing.
The `--trace` mode replays `mission/trace.jsonl` decisions and reports match
rate, coverage and execution results per iteration. `--variants coverage,linear`
compares the coverage-aware planner with the phase-ordered linear planner on the
same trace and reports matches, mismatches, coverage and errors per variant.
`--packs` compares skill-pack profiles (`recorded`, `all`, pack names or `+`
combinations such as `core+web`); combined with `--variants`, it crosses each
planner with each pack profile. Recorded actions missing from a profile's
registry are reported as replay errors.

### 8. Run owscan separately
```bash
# Direct PHP execution
php tools/owscan/owscan.php -u https://target.com:4280/

# Via wrapper (auto-parses to pentx format)
python3 lib/owscan_wrapper.py https://target.com:4280/ output/owscan
```

---

## Phase-by-Phase Workflow (for the agent)

For the default mission, run `python3 pentx.py <target>` and let the mission
controller and `ActionExecutor` drive the OODA loop. The breakdown below maps
the actions to their session artifacts for operators; there is no separate
phase-runner command.

### Phase 1 — Reconnaissance & Asset Inventory
**Deliverable:** `<session>/phase1-recon/{assets.txt, live.txt, findings.jsonl}`
- Enumerate subdomains (amass, subfinder) → `assets.txt`.
- Probe live hosts + tech stack (httpx) → `live.txt`.
- Run nuclei quick scan; findings logged as **Potential**.

### Phase 2 — Deep Scanning & Enumeration
**Deliverable:** `<session>/phase2-scan/{nmap_vuln.xml, ffuf/, nikto.txt, findings.jsonl}`
- `nmap -sV --script=vuln,auth,exploit,discovery,default` (+ `-O` if root).
  *OS detection needs root; Pentx runs version + NSE scripts only.*
- Web content fuzzing (ffuf) + nikto.
- Cross-validate nmap ports vs httpx lives → mark Confirmed.

### Phase 3 — Vulnerability Assessment + PoC
**Deliverable:** `<session>/phase3-vuln/{sqlmap/, findings.jsonl}`
- SQLi (sqlmap, safe `--batch`), LFI/XSS/SSRF probes, security-headers, TLS check.
- **A confirmed finding requires a replayable PoC** (captured request/response); without one it remains `Suspected`.

### Phase 4 — Exploitation & PoC Capture
**Deliverable:** `<session>/phase4-exploit/{findings.jsonl, poc/*.txt, heuristic JSON}`
- Authorized, bounded validation only; no destructive action bypasses the gate.
- sqlmap `--dump` (one table) for confirmed SQLi; default-cred test; banner grab.
- Captured PoC artifacts are written when a request/response is available, not
  automatically for every finding.
- Phase 4 heuristic JSON outputs (`post-exploit.json`, `lateral-movement.json`,
  `data-exfil.json`, `persistence.json`, `token-theft.json`,
  `credential-dumping.json`) are always labelled `Suspected` in the observation
  service/dashboard and never counted as `Confirmed`.

### Phase 5 — Reporting
**Deliverable:** `<session>/{report.html, report.md, exec-summary.html, exec-summary.md, findings-merged.json, findings.csv, findings.sarif, poc-full/}`
- Merges findings, deduplicates, and normalizes statuses: `Confirmed` requires a
  valid replayable artifact; otherwise the finding is downgraded to `Suspected`.
- Full technical report, print-ready executive summary, and PoC details only
  where captured request/response evidence exists; heuristic outputs remain
  `Suspected`.
- CSV and SARIF 2.1.0 exports for spreadsheets and CI/CD.

> See `references/methodology.md` for the detailed methodology, PoC template, and
> severity/CVSS guidance.

---

## PoC Format (enforced)

Every `Confirmed` finding MUST include a replayable, artifact-backed PoC.
Findings without valid evidence are normalized to `Suspected`. For findings
with captured request/response evidence, the report generator emits:

1. **Description** + CWE + affected endpoint/parameter.
2. **Evidence** — raw tool output.
3. **Proof of Concept** — exact HTTP request → HTTP response that demonstrates the
   vulnerability (e.g., SQLi boolean `1=1` vs `1=0` differing response, LFI reading
   `/etc/passwd`, reflected XSS payload unencoded).
4. **Severity** (CVSS v3.1).
5. **Remediation** — specific, actionable fix.
6. **Impact** — what an attacker achieves.

PoC artifacts are written to `output/poc-full/poc-<host>-<port>-<name>.txt` only
when captured request/response evidence is present.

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
- **Operator mandate.** The signed mandate is the authorization envelope; the
  operator can deny, revoke, or abort. The agent never overrides an explicit
  deny and never promotes itself to Auto-Pilot. Applied amendments re-sign the
  mandate with a fresh nonce and are recorded in signed history; Auto-Pilot may
  auto-apply only the bounded signed `autonomy.auto_approval` cases.
- **Fail-closed scope.** Active roots only; CNAME/CDN vhost with pinned
  addresses; metadata/link-local/loopback excluded. `--operator-scope` may narrow
  or clarify the mandate, not broaden it.
- **No autonomous destructive actions.** Tier 3 requires two ephemeral signals
  or a signed window, plus compensation. `--approve-plan`/`--override` alone does
  not authorize it.
- **Budget and integrity are enforced.** Expiry, approval consumption, ledger
  integrity, and budget are gate decisions, not advisory signals.
- **Read-only options.** `--no-exploit` and `--safe-mode` still apply; safe mode
  routes active actions to the human for a decision instead of silently refusing.
- sqlmap runs with `--batch` (non-interactive).
- All HTTP probes use short timeouts; stop on impact.
- **No secrets in reports or logs.**

---

## Output Structure
```
output/
├── sessions/<session-id>/    # default mission workspace
│   ├── session.json          # durable session manifest
│   ├── mission/
│   │   ├── state.json        # resumable state, skill packs, coverage
│   │   ├── execution.json    # human authorization + execution summary
│   │   ├── target-profile.json # inferred services, technologies, capabilities
│   │   ├── coverage.json     # per-domain technique coverage and blockers
│   │   ├── trace.jsonl       # append-only OODA decision and result trace
│   │   ├── summary.md        # session, profile, coverage, gate decisions, OODA timeline
│   │   └── approvals.jsonl   # append-only human decision journal
│   ├── gate-audit.jsonl
│   ├── phase1-recon/         # recon assets, live hosts, nuclei, findings
│   ├── phase2-scan/          # nmap xml, ffuf, nikto, findings
│   ├── phase3-vuln/          # sqli, lfi/xss/ssrf/header/tls PoCs + findings
│   ├── phase4-exploit/       # poc artifacts, banner verification
│   ├── report.html           # HTML report (exec + PoC cards)
│   ├── report.md             # Full technical Markdown report
│   ├── exec-summary.html     # Print-ready A4 executive summary
│   ├── exec-summary.md       # Leadership summary (Markdown mirror)
│   ├── findings-merged.json  # Machine-readable findings
│   ├── findings.csv          # Spreadsheet export
│   ├── findings.sarif        # SARIF 2.1.0 export for CI/CD
│   └── poc-full/             # Per-finding PoC .txt artifacts
```

---

## Files in this skill
- `scripts/pentx.py` — mission CLI over the single `ActionExecutor` engine
- `scripts/approval_server.py` — loopback approval API launcher
- `scripts/approval_cli.py` — operator CLI for approvals
- `scripts/benchmark_planner.py` — deterministic planner benchmark CLI
- `scripts/tools_check.sh` — tool availability check
- `scripts/lib/mission.py` — mission controller, durable state and execution summary
- `scripts/lib/target_profile.py` — inferred target profile
- `scripts/lib/technique_card.py` — technique cards and default catalogue
- `scripts/lib/skill_pack.py` — selectable web/api/cloud/infrastructure packs
- `scripts/lib/technique_actions.py` — executable pack technique handlers
- `scripts/lib/coverage_matrix.py` — per-domain coverage and blockers
- `scripts/lib/skill_router.py` — deterministic technique routing
- `scripts/lib/benchmark.py` — offline linear-versus-coverage benchmark
- `scripts/lib/mission_trace.py` — append-only mission decision trace
- `scripts/lib/trace_benchmark.py` — recorded-trace planner replay, variant and pack ablation
- `scripts/lib/session.py` — durable session store (create/list/resolve/resume)
- `scripts/lib/mandate.py` — signed mandate schema, canonicalization, HMAC verification
- `scripts/lib/mandate_wizard.py` — interactive questionnaire, answers-file form, summary sheet
- `scripts/lib/mandate_evolution.py` — dynamic signed amendments and `0600` proposal store
- `scripts/lib/ephemeral_attestation.py` — two-signal Tier 3 ephemeral attestation
- `scripts/lib/scope_resolver.py` — complete fail-closed scope resolver
- `scripts/lib/scope_context.py` — scope enforcement context (fail-closed)
- `scripts/lib/risk_gate.py` — mandate/scope/budget gate and approvals
- `scripts/lib/risk_budget.py` — atomic risk budgets and durable ledger
- `scripts/lib/baseline_calibration.py` — bounded baseline calibration and fallback
- `scripts/lib/detection_score.py` — versioned adaptive DetectionScore
- `scripts/lib/circuit_breaker.py` — branch-scoped circuit breaker and typed suspension
- `scripts/lib/destruction_policy.py` — authoritative destruction tiers and profiles
- `scripts/lib/destructive_window.py` — signed single-use destructive windows
- `scripts/lib/destructive_gate.py` — bounded destructive batches and gate integration
- `scripts/lib/compensation.py` — verified compensation plans and adapters
- `scripts/lib/approvals.py` — append-only, hash-chained approval ledger
- `scripts/lib/action_journal.py` — hash-chained action WAL
- `scripts/lib/approval_api.py` — loopback HTTP approval API
- `scripts/lib/approval_client.py` — approval API client
- `scripts/lib/execution_policy.py` — execution profiles, directives, human authorization
- `scripts/lib/planner.py` — OODA action planner
- `scripts/lib/action_executor.py` — action execution and feedback
- `scripts/lib/action_registry.py` — action catalogue
- `scripts/lib/risk_engine.py` — risk assessment
- `scripts/lib/risk_policy.py` — risk policy helpers
- `scripts/lib/mission_report.py` — mission summary writer
- `scripts/lib/findings_schema.py` — findings schema and validation
- `scripts/lib/run_context.py` — per-phase run context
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
