# Projet-Shadow Controlled Offense Platform (COP)

## PENTX AUTONOMY DOCTRINE (V1.0)

- **Default Mode:** Co-Pilot (suspension on strategic shifts).
- **Mandate:** Every mission requires a signed mandate; verify it at every gate.
- **Scope Policy:** Fail-closed. Active roots only. CNAME/CDN vhost-only.
- **Tier 3 Rule:** Requires Ephemeral Attestation (2 signals) OR Signed Window.
- **Budget:** Dynamic Noise Model. No static limits; no bypass in degraded mode.
- **Evidence:** No "Confirmed" without a replayable artifact.
- **Integrity:** A corrupt WAL/ledger stops execution; never continue silently.
- **Approvals:** Single-use, TTL-bound, hash-chained; the loopback API requires a
  token at `~/.pentx/token` with `0600` permissions.
- **Secrets:** Never in the graph, journal, logs, snapshots, or reports.
- **Operator:** The operator owns the mandate and may deny/revoke/abort. The agent
  never overrides an explicit deny or promotes itself to Auto-Pilot.

This block is normative. If this file or `SKILL.md` conflicts with an accepted
ADR or `docs/VISION.md`, the ADR/vision wins. Read
`docs/README.md`, `docs/adr/README.md`, and `docs/plan/README.md` before changing
scope, approval, budget, destruction, evidence, storage, or reporting behavior.

## Mission model

Target, goal, and mandate are the inputs. The mission controller runs an OODA
loop with one or more branches:

- **Co-Pilot (default):** execute tactically; suspend the affected branch on
  scope extension, tier increase, 80% budget, destructive batch, or
  mandate/policy change. Other branches continue.
- **Auto-Pilot (opt-in):** execute within the signed mandate without per-branch
  confirmation; stop at 100% budget and on integrity errors.

A plan approval is a strategic decision, not blanket authorization for unbounded
actions. Scope, tier, budget, expiry, and ledger integrity are enforced at the
gate.

## Pipeline

1. Discovery and surface mapping (recon, assets, live hosts).
2. Scanning and enumeration (ports, services, content).
3. Vulnerability assessment (validation, evidence).
4. Controlled exploitation (reversible validation by default; Tier 3 only via the
   ephemeral/window path).
5. Reporting (HTML, Markdown, JSON, CSV, SARIF) with evidence status and redaction.

On target resistance (WAF, 403/429/503, challenge, latency), reduce rate,
publish the resistance signal, and re-plan. Do not retry blindly.

## Approval workflow

- Default mission: `python3 scripts/pentx.py <target>` with a mandate.
- Pending plan/action: review `mission/summary.md` and the approval ID; decide
  with `--approval-id <ID>`, `--approve-action ACTION`, or the authenticated
  loopback API.
- API token: `pentx auth init` creates `~/.pentx/token` with `0600`. Never expose
  the API; it binds loopback only.
- Approvals are single-use and TTL-bound. Expired, replayed, revoked, or tampered
  approvals deny.
- Keep `--safe-mode` and `--no-exploit` available for read-only runs.

## Commands

Use the pentx CLI as the single entry point. See `skills/pentx/SKILL.md` and
`skills/pentx/README.md` for the CLI surface. Do not reimplement pipeline phases
in the prompt.

## Development

Before committing, run from `agent/skills/pentx/scripts`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -q
python3 benchmark_planner.py
python3 pentx.py --list-skill-packs
```

CI runs these checks and more on Python 3.11-3.14. Tests must stay hermetic and
must not require nmap, nuclei, SQLmap, or other host security tools.

## Security boundaries

- No active action outside an active scope root.
- No Tier 3 without two signals or a signed window.
- No `Confirmed` finding without evidence.
- No secret in outputs.
- No execution after `Integrity-Error`.
- No safety bypass in degraded mode.
- No scope expansion without an operator-visible event.

## Output

Reports and evidence are the deliverable: `report.html`, `report.md`,
`exec-summary.md`, `findings-merged.json`, `poc-full/`, plus session and mission
audit artifacts. Never log secrets or raw credentials. Preserve
`session.json`, `mission/state.json`, `mission/execution.json`,
`mission/trace.jsonl`, `mission/approvals.jsonl`, `mission/actions.jsonl`, and
`graph-events.jsonl` for audit and replay.
