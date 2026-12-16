#!/usr/bin/env python3
"""
pentx.py — Main VAPT orchestrator CLI (ENHANCED).
Runs all 5 phases, generates detailed report with PoC.
Now includes offensive methodology, memory mapping, and attacker mindset recon.

Usage:
  python3 pentx.py <target> [output-dir] [options]

Offensive Mode Options:
  --recon-rapid      Fast recon + takeover detection
  --memory-mapping   Enable attack surface mapping & dependency tracking
  --offensive        Enable offensive methodology (auth bypass, privesc, etc.)
  --attacker-mindset Full attacker simulation across all phases

Auth Options:
  auth init [--rotate] Create or rotate the local approval API token (~/.pentx/token, 0600)

Mandate Options:
  mandate init [--rotate] Create or rotate the local mandate signing key (~/.pentx/mandate.key, 0600)

Gate Options:
  --goal GOAL          Operational goal (default: RECON)
  --operator-cap LEVEL  Maximum profile level (default: Critical)
  --operator-floor LEVEL Minimum profile level (default: Medium)
  --autonomy LEVEL     assisted (default) or full
  --approve-plan       Approve the mission plan non-interactively
  --quick-approval     Allow per-action TTY approval for Critical actions
  --override ACTION    Legacy flag: hard-deny actions remain denied (ADR-0004)
  --session ID|last    Resume a durable session (or use --fresh for a new one)
  --list-sessions      List durable sessions and exit
  --safe-mode          Only PASSIVE/SCAN actions without human plan approval

Phases:
  1. Reconnaissance & OSINT   (subdomain, tech, nuclei quick, cloud, JS analysis)
  2. Deep Scanning            (nmap vuln, ffuf, nikto, service dependency maps)
  3. Vulnerability Assessment (sqli, lfi/xss/ssrf, headers, auth bypass, JWT, BL)
  4. Exploitation & PoC       (safe validation, privesc, lateral movement, data paths)
  5. Reporting                (HTML + Markdown + Executive Summary + Attack Surface)
"""

import sys, argparse
from pathlib import Path
from urllib.parse import urlparse

# ensure scripts/lib is in path
SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
sys.path.insert(0, str(LIB_DIR))

from run_context import RunContext
from session import SessionStore, format_sessions

def parse_target(target):
    """Parse target URL, extract host, port, scheme."""
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    parsed = urlparse(target)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    scheme = parsed.scheme
    return host, port, scheme

def tools_check():
    """Print which pentx tools are available / missing."""
    from tool_manager import check_pentx_tools
    
    print("=" * 60)
    print("  Pentx Tool Availability Check")
    print("=" * 60)
    
    status = check_pentx_tools()
    for tool, info in status.items():
        avail = "✅ AVAILABLE" if info["installed"] else "❌ MISSING"
        req = "[REQUIRED]" if info["required"] else "[optional]"
        print(f"  {tool:<14s} {avail} {req}")
    
    print("=" * 60)
    print("  Missing tools: auto-install with")
    print("    python3 lib/tool_manager.py auto")
    print("=" * 60)

def _build_operator_grant(args):
    from risk_gate import OperatorGrant, parse_duration

    overrides = {}
    if args.override:
        if not args.override_reason:
            raise ValueError("--override requires --override-reason")
        override_expiry = (
            parse_duration(args.override_expires)
            if args.override_expires
            else None
        )
        for raw_action in args.override:
            action = str(raw_action).strip().upper()
            if not action:
                continue
            overrides[action] = {
                "reason": args.override_reason,
                "expires_at": override_expiry,
                "acknowledged": True,
            }

    expires_at = (
        parse_duration(args.operator_expires)
        if args.operator_expires
        else None
    )
    return OperatorGrant(
        operator_id=args.operator_id,
        cap=args.operator_cap,
        floor=args.operator_floor,
        autonomous=args.autonomous,
        autonomy=getattr(args, "autonomy", "assisted"),
        scope=list(args.operator_scope or []),
        expires_at=expires_at,
        manual_overrides=overrides,
        quick_approval=args.quick_approval,
    )


def build_gate(args, out):
    from risk_gate import GateAudit, RiskGate, load_gate_policy

    audit_path = Path(args.gate_log) if args.gate_log else Path(out) / "gate-audit.jsonl"
    policy = load_gate_policy(args.gate_policy) if args.gate_policy else None
    return RiskGate(
        gate_policy=policy,
        operator_grant=_build_operator_grant(args),
        safe_mode=args.safe_mode,
        audit=GateAudit(audit_path),
        approval_ledger_path=str(Path(out) / "mission" / "approvals.jsonl"),
    )


def _phase_gate(context, action, label, *, phase=None):
    auth = context.authorize_phase(action, label, phase=phase)
    if auth.allowed:
        return True
    if auth.skipped:
        return False
    print(f"  [CONTEXT] {label} halted: {auth.reason}")
    return None


def run_pentx(target, out_dir="output", no_exploit=False, only_phase=None, fast=False,
              target_port=None, skip_nmap=False, skip_nuclei=False,
              recon_rapid=False, memory_mapping=False, offensive=False,
              attacker_mindset=False, no_rea=False, gate=None, goal="RECON",
              safe_mode=False, context=None):
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    print(f"\n{'='*60}")
    print(f"  Pentx VAPT — Target: {target}")
    print(f"  Output dir: {out.resolve()}")
    if offensive or attacker_mindset:
        print(f"  MODE: {'Attacker Mindset' if attacker_mindset else 'Offensive'}")
    print(f"{'='*60}\n")

    host, port, scheme = parse_target(target)
    if target_port:
        port = int(target_port)
    base_url = f"{scheme}://{host}:{port}" if port not in (80, 443) else f"{scheme}://{host}"

    context = context or RunContext.create(
        target, out, base_url, goal=goal, gate=gate, safe_mode=safe_mode
    )
    context.base_url = base_url
    goal = context.goal
    gate = context.gate
    safe_mode = context.safe_mode

    def phase(n, label):
        return only_phase is None or int(only_phase)==n

    if phase(1, "recon"):
        phase_context = context.for_phase(1)
        allowed = _phase_gate(phase_context, "SCAN", "Phase 1", phase=1)
        if allowed is None:
            return
        if allowed:
            print("\n" + "="*60)
            print("  PHASE 1: Reconnaissance & Asset Inventory")
            print("="*60)
            import phase_recon
            r1 = phase_recon.run(
                target, out_dir=out, base_url=base_url,
                no_rea=no_rea, context=phase_context,
            )

    if phase(2, "scan") and not skip_nmap:
        phase_context = context.for_phase(2)
        allowed = _phase_gate(phase_context, "SCAN", "Phase 2", phase=2)
        if allowed is None:
            return
        if allowed:
            print("\n" + "="*60)
            print("  PHASE 2: Deep Scanning & Enumeration")
            print("="*60)
            import phase_scan
            # pass phase1 live.txt if available
            live_path = str(out/"phase1-recon/live.txt")
            r2 = phase_scan.run(
                target, out_dir=out, base_url=base_url,
                phase1_live=live_path if Path(live_path).exists() else None,
                context=phase_context,
            )

    if phase(3, "vuln") and not skip_nuclei:
        phase_context = context.for_phase(3)
        allowed = _phase_gate(phase_context, "VALIDATE", "Phase 3", phase=3)
        if allowed is None:
            return
        if allowed:
            print("\n" + "="*60)
            print("  PHASE 3: Vulnerability Assessment + Proof-of-Concept")
            print("="*60)
            import phase_vuln
            r3 = phase_vuln.run(
                target, out_dir=out, base_url=base_url, context=phase_context
            )

    if phase(4, "exploit") and not no_exploit:
        print("\n" + "="*60)
        print("  PHASE 4: Exploitation & PoC Generation")
        print("="*60)
        import phase_exploit
        r4 = phase_exploit.run(
            target, out_dir=out, base_url=base_url,
            context=context.for_phase(4),
        )

    if phase(5, "report"):
        print("\n" + "="*60)
        print("  PHASE 5: Reporting")
        print("="*60)
        import report_gen
        report_gen.run(out_dir=out)

    print(f"\n{'='*60}")
    print(f"  Pentx VAPT Complete!")
    print(f"  Reports:  {out.resolve()}/report.html")
    print(f"            {out.resolve()}/report.md")
    print(f"            {out.resolve()}/exec-summary.md")
    print(f"{'='*60}\n")

def _session_host(value):
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "//" + text
    return (urlparse(text).hostname or "").strip(".").lower()


def resolve_session(args, store):
    """Resolve the durable session for a mission run."""
    if args.session:
        record = store.resolve(args.session)
        if record is None:
            raise ValueError(f"session not found: {args.session}")
        return record
    base = Path(args.output)
    if not args.fresh:
        manifest = base / "session.json"
        if manifest.exists():
            try:
                return store.load(manifest)
            except Exception:
                pass
        if (base / "mission" / "state.json").exists():
            record = store.create(
                args.target,
                args.goal,
                workspace=base,
                name=args.session_name,
                resume=True,
            )
            store.register(record)
            return record
        wanted = _session_host(args.target)
        for row in store.list():
            if (
                _session_host(row.target) == wanted
                and str(row.goal).upper() == str(args.goal).upper()
            ):
                return row
    record = store.create(args.target, args.goal, name=args.session_name)
    store.register(record)
    return record


def run_mission(target, out_dir="output", *, gate=None, goal="RECON",
                max_iterations=5, stop_after_no_new=2, budget_seconds=1800,
                fresh=False, approve_plan=None, approve_actions=None,
                autonomy="assisted", session=None, session_root=None,
                session_name=None,
                super_audit=False,
                data_policy="canary", no_exploit=False, safe_mode=False,
                fast=False, skip_nmap=False, skip_nuclei=False, no_rea=False,
                interactive=None, scope=None, excluded=None, ports=None,
                target_port=None, wait_approval=False, approval_timeout=300,
                approval_id=None, skill_packs=None):
    """Run the execution-centric mission controller + OODA loop."""
    from mission import MissionController

    controller = MissionController(
        target,
        out_dir=out_dir,
        goal=goal,
        gate=gate,
        fresh=fresh,
        max_iterations=max_iterations,
        stop_after_no_new=stop_after_no_new,
        budget_seconds=budget_seconds,
        approve_plan=approve_plan,
        approve_actions=approve_actions,
        autonomy=autonomy,
        session=session,
        session_root=session_root,
        session_name=session_name,
        super_audit=super_audit,
        data_policy=data_policy,
        no_exploit=no_exploit,
        safe_mode=safe_mode,
        fast=fast,
        skip_nmap=skip_nmap,
        skip_nuclei=skip_nuclei,
        no_rea=no_rea,
        interactive=interactive,
        scope=scope,
        excluded=excluded,
        ports=ports,
        target_port=target_port,
        wait_approval=wait_approval,
        approval_timeout=approval_timeout,
        approval_id=approval_id,
        skill_packs=skill_packs,
    )
    return controller.run()


def run_swarm_pipeline(target, out_dir="output", agents=4, rounds=3,
                       per_round_seconds=300, concurrency=8,
                       seed_hosts=None, allowed_ports=None,
                       no_exploit=False, only_phase=None, fast=False,
                       target_port=None, skip_nmap=False, skip_nuclei=False,
                       no_rea=False, gate=None, goal="RECON", safe_mode=False,
                       context=None):
    """Run the 5-phase pipeline, then the coordinated swarm, then report.

    The swarm consumes Phase 1 artefacts (live hosts) as seed assets, claims
    work from a shared coverage ledger, correlates chains, and writes its
    findings into output/phase4-swarm/findings.jsonl so report_gen picks them up.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    context = context or RunContext.create(
        target, out, goal=goal, gate=gate, safe_mode=safe_mode
    )
    goal = context.goal
    gate = context.gate
    safe_mode = context.safe_mode

    print("\n" + "=" * 60)
    print("  Pentx SWARM — authorized multi-agent assessment")
    print(f"  Target: {target}")
    print(f"  Agents: {agents}  Rounds: {rounds}  Budget/round: {per_round_seconds}s")
    print("=" * 60)

    # Phase 1-4 first: gives the swarm real assets and probe targets.
    run_pentx(
        target, out_dir=str(out), no_exploit=no_exploit, only_phase=only_phase,
        fast=fast, target_port=target_port, skip_nmap=skip_nmap,
        skip_nuclei=skip_nuclei, no_rea=no_rea, gate=gate, goal=goal,
        safe_mode=safe_mode, context=context,
    )

    # Discover live hosts from Phase 1 to seed the swarm.
    discovered = []
    live_file = out / "phase1-recon" / "live.txt"
    if live_file.exists():
        for line in live_file.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            if "://" in line:
                from urllib.parse import urlparse as _up
                host = _up(line).hostname
                if host:
                    discovered.append(host)
            else:
                discovered.append(line.split(":")[0])

    seeds = list(dict.fromkeys((seed_hosts or []) + discovered))[:25]

    from risk_gate import GateBlocked

    swarm_context = context.for_phase(4)
    try:
        swarm_decision = swarm_context.require_action(
            "PROBE", target=context.base_url
        )
    except GateBlocked as blocked:
        print(f"  [CONTEXT] Swarm skipped: {blocked}")
        import report_gen
        report_gen.run(out_dir=str(out))
        return {
            "blocked": True,
            "reason": str(blocked),
            "findings_total": 0,
            "severity": "blocked",
        }

    if swarm_decision is not None:
        swarm_profile = swarm_decision.profile
        concurrency = min(concurrency, int(swarm_profile.concurrency))
        if swarm_profile.dry_run:
            print("  [CONTEXT] Swarm skipped by dry-run execution profile")
            import report_gen
            report_gen.run(out_dir=str(out))
            return {
                "blocked": True,
                "reason": "dry_run",
                "findings_total": 0,
                "severity": "dry_run",
            }

    try:
        from swarm.orchestrator import run_swarm
    except ImportError as exc:
        raise RuntimeError(
            "--swarm is unavailable: the swarm orchestrator is not installed"
        ) from exc
    summary = run_swarm(
        target,
        out_dir=str(out),
        agents=agents,
        rounds=rounds,
        per_round_seconds=per_round_seconds,
        concurrency=concurrency,
        extra_hosts=[h for h in (seed_hosts or []) if h],
        allowed_ports=[p for p in (allowed_ports or []) if p],
        seed_hosts=seeds,
        verbose=True,
    )

    # Regenerate the consolidated report including swarm findings.
    print("\n" + "=" * 60)
    print("  PHASE 5 (with swarm findings): Reporting")
    print("=" * 60)
    import report_gen
    report_gen.run(out_dir=str(out))

    print(f"\n{'='*60}")
    print("  Pentx SWARM Complete")
    print(f"  Findings: {summary.get('findings_total')}  "
          f"Severity: {summary.get('severity')}")
    print(f"  Reports:  {out.resolve()}/report.html")
    print(f"            {out.resolve()}/report.md")
    print(f"            {out.resolve()}/phase4-swarm/exports/chain-graph.json")
    print(f"{'='*60}\n")
    return summary


def run_owscan(target, out_dir="output"):
    """Run owscan as standalone tool."""
    from owscan_wrapper import run_owscan as owscan_run
    print(f"\n{'='*60}")
    print(f"  OWScan — Target: {target}")
    print(f"{'='*60}\n")
    result = owscan_run(target, out_dir)
    if "error" in result:
        print(f"  Error: {result['error']}")
        return
    print(f"  Found {len(result['findings'])} potential issues")
    for f in result["findings"]:
        print(f"    [{f['severity']}] {f['name']}: {f['description'][:80]}")
    print(f"\n  Log: {result.get('output_file', 'N/A')}")

def run_auth_cli(argv):
    """Manage the local approval API token without ever printing it."""
    from approval_api import ApprovalAuthError, init_token

    parser = argparse.ArgumentParser(
        prog="pentx auth",
        description="Manage the local pentx approval API token",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    init_cmd = commands.add_parser(
        "init",
        help="create the approval API token at ~/.pentx/token (mode 0600)",
    )
    init_cmd.add_argument(
        "--rotate",
        action="store_true",
        help="replace an existing token (invalidates old clients)",
    )
    init_cmd.add_argument("--token-file", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        path = init_token(args.token_file, rotate=args.rotate)
    except (ApprovalAuthError, OSError) as exc:
        print(f"pentx auth: {exc}", file=sys.stderr)
        return 1
    print(f"Approval API token ready at {path} (mode 0600)")
    return 0


def run_mandate_cli(argv):
    """Manage the local mandate signing key without ever printing it."""
    from mandate import MandateError, init_key

    parser = argparse.ArgumentParser(
        prog="pentx mandate",
        description="Manage the local pentx mandate signing key",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    init_cmd = commands.add_parser(
        "init",
        help="create the mandate signing key at ~/.pentx/mandate.key (mode 0600)",
    )
    init_cmd.add_argument(
        "--rotate",
        action="store_true",
        help="replace an existing key (invalidates mandates signed with it)",
    )
    init_cmd.add_argument("--key-file", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        path = init_key(args.key_file, rotate=args.rotate)
    except (MandateError, OSError) as exc:
        print(f"pentx mandate: {exc}", file=sys.stderr)
        return 1
    print(f"Mandate signing key ready at {path} (mode 0600)")
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "auth":
        status = run_auth_cli(sys.argv[2:])
        if status:
            raise SystemExit(status)
        return
    if len(sys.argv) > 1 and sys.argv[1] == "mandate":
        status = run_mandate_cli(sys.argv[2:])
        if status:
            raise SystemExit(status)
        return

    parser = argparse.ArgumentParser(
        description="Pentx VAPT orchestrator",
        epilog=(
            "Manage local credentials: python3 pentx.py auth init [--rotate] ; "
            "python3 pentx.py mandate init [--rotate]"
        ),
    )
    parser.add_argument("target", nargs='?', help="Target URL or host")
    parser.add_argument("output", nargs='?', default="output", help="Output directory")
    parser.add_argument("--phase", type=int, help="Run single phase (1-5) with the legacy pipeline")
    parser.add_argument("--legacy-pipeline", action="store_true",
                        help="Use the legacy linear phase pipeline instead of the mission controller")
    parser.add_argument("--no-exploit", action="store_true", help="Skip Phase 4")
    parser.add_argument("--fresh", action="store_true",
                        help="Start a new mission/session instead of resuming durable state")
    parser.add_argument("--session", help="Resume a session id, prefix, path, or 'last'")
    parser.add_argument("--session-name", help="Human-readable name for a new session")
    parser.add_argument("--session-root", default=None,
                        help="Session registry root (default: OUTPUT/sessions)")
    parser.add_argument("--list-sessions", action="store_true",
                        help="List durable sessions and exit")
    parser.add_argument("--max-iterations", type=int, default=5,
                        help="Mission: maximum OODA iterations (default: 5)")
    parser.add_argument("--stop-after-no-new", type=int, default=2,
                        help="Mission: stop after N iterations without new findings (default: 2)")
    parser.add_argument("--mission-budget", type=int, default=1800,
                        help="Mission: total budget in seconds (default: 1800)")
    parser.add_argument("--approve-plan", action="store_true", default=None,
                        help="Approve the mission plan non-interactively (all actions authorized)")
    parser.add_argument("--approve-action", action="append", default=[],
                        help="Pre-approve one action, e.g. EXPLOIT_OTHER (repeatable)")
    parser.add_argument("--wait-approval", action="store_true",
                        help="Wait for an external approval decision instead of exiting")
    parser.add_argument("--approval-timeout", type=int, default=300,
                        help="Seconds to wait for approval (default: 300)")
    parser.add_argument("--approval-id",
                        help="Resume the mission with a specific approved approval ID")
    parser.add_argument("--super-audit", action="store_true",
                        help="Advanced mode: require explicit operator scope instead of auto-inference")
    parser.add_argument("--exclude", action="append", default=[],
                        help="Mission: host or domain to quarantine (repeatable)")
    parser.add_argument("--data-policy", default="canary", choices=["canary", "controlled_exfil"],
                        help="Mission data handling policy (default: canary)")
    parser.add_argument("--fast", action="store_true", help="Skip nmap + nuclei, fast scan")
    parser.add_argument("--target-port", type=int, help="Override target port")
    parser.add_argument("--skip-nmap", action="store_true", help="Skip nmap scan")
    parser.add_argument("--skip-nuclei", action="store_true", help="Skip nuclei scan")
    parser.add_argument("--no-rea", action="store_true", help="Skip REA (Reverse Engineer Anything) integration")
    # ── Offensive Mode ──
    parser.add_argument("--recon-rapid", action="store_true", help="Fast recon + takeover detection")
    parser.add_argument("--memory-mapping", action="store_true", help="Attack surface mapping & dependency tracking")
    parser.add_argument("--offensive", action="store_true", help="Offensive methodology (auth bypass, privesc, etc.)")
    parser.add_argument("--attacker-mindset", action="store_true", help="Full attacker simulation across all phases")
    # ── Swarm mode ──
    parser.add_argument("--swarm", action="store_true",
                        help="Unavailable: swarm orchestrator module is not installed")
    parser.add_argument("--agents", type=int, default=4, help="Swarm: number of agents (default: 4)")
    parser.add_argument("--rounds", type=int, default=3, help="Swarm: max coordination rounds (default: 3)")
    parser.add_argument("--per-round-seconds", type=int, default=300,
                        help="Swarm: per-round time budget in seconds (default: 300)")
    parser.add_argument("--concurrency", type=int, default=8,
                        help="Swarm: worker thread concurrency (default: 8)")
    parser.add_argument("--seed-host", action="append", default=[],
                        help="Swarm: additional authorized seed host (repeatable)")
    parser.add_argument("--allowed-port", action="append", type=int, default=[],
                        help="Swarm: restrict scope to these ports (repeatable)")
    # ── Gate / authorization ──
    parser.add_argument("--goal", default="RECON",
                        choices=["RECON", "FOOTHOLD", "PRIV_ESC", "LATERAL",
                                 "DATA_READ", "DATA_EXFIL", "PERSISTENCE", "IMPACT"],
                        help="Operational goal (default: RECON)")
    parser.add_argument("--operator-id", default="operator", help="Operator identity for the grant")
    parser.add_argument("--operator-cap", default="Critical",
                        help="Maximum execution profile tier or numeric level (default: Critical)")
    parser.add_argument("--operator-floor", default="Medium",
                        help="Minimum execution profile tier or numeric level (default: Medium)")
    parser.add_argument("--operator-scope", action="append", default=[],
                        help="Authorized host or domain (repeatable; default: exact target host)")
    parser.add_argument("--operator-expires", help="Grant expiry, e.g. 2h or 2026-12-31T23:59:59Z")
    parser.add_argument("--quick-approval", action="store_true",
                        help="Allow per-action TTY approval for Critical actions")
    parser.add_argument("--override", action="append", default=[],
                        help="Legacy flag: hard-deny actions remain denied (ADR-0004)")
    parser.add_argument("--override-reason", help="Required justification for --override")
    parser.add_argument("--override-expires", help="Override expiry, e.g. 30m")
    parser.add_argument("--gate-policy", help="Path to gate_policy.json")
    parser.add_argument("--gate-log", help="Gate audit JSONL path (default: OUTPUT/gate-audit.jsonl)")
    parser.add_argument("--autonomy", choices=["assisted", "full"],
                        default="assisted",
                        help="Operator autonomy: assisted requires one human plan approval (default); full skips the plan approval and asks only for high-risk actions")
    parser.add_argument("--skill-pack", action="append", default=[],
                        metavar="PACK",
                        help="Activate a technique pack (repeatable): web, api, cloud, infrastructure, all")
    parser.add_argument("--list-skill-packs", action="store_true",
                        help="List available technique packs and exit")
    parser.add_argument("--autonomous", action="store_true",
                        help="Allow future profile step-up after stable feedback (reductions are always applied)")
    # ── Safety / utility ──
    parser.add_argument("--safe-mode", action="store_true", help="Disable all active validation/exploitation")
    parser.add_argument("--check", action="store_true", help="Check tool availability")
    parser.add_argument("--report", help="Regenerate report from output dir")
    parser.add_argument("--tools", nargs='+', help="Tool manager commands: status|install|list|auto")
    parser.add_argument("--owscan", help="Run owscan standalone")
    parser.add_argument("--obscura", help="Unavailable: obscura wrapper is not installed")
    parser.add_argument("--timeout", type=int, default=300, help="Per-phase timeout")
    args = parser.parse_args()

    if args.swarm:
        parser.error(
            "--swarm is unavailable: the swarm orchestrator module is not installed"
        )

    if args.obscura:
        parser.error(
            "--obscura is unavailable: the obscura wrapper is not installed"
        )

    if args.check:
        tools_check()
        return

    if args.report:
        import report_gen
        report_gen.run(args.report)
        return

    if args.tools:
        from tool_manager import main as tm_main
        # Reconstruct argv for tool_manager
        sys.argv = ["tool_manager.py"] + args.tools
        tm_main()
        return

    if args.owscan:
        run_owscan(args.owscan, args.output)
        return

    session_root = (
        Path(args.session_root)
        if args.session_root
        else Path(args.output) / "sessions"
    )
    store = SessionStore(session_root)

    if args.list_sessions:
        print(format_sessions(store.list()))
        return

    if args.list_skill_packs:
        from skill_pack import SkillPackRegistry

        for pack in SkillPackRegistry().describe():
            default = " [default]" if pack["default"] else ""
            print(
                f"{pack['pack_id']:<16} {pack['name']}{default}: "
                f"{pack['description']} "
                f"({len(pack['techniques'])} technique(s))"
            )
        return

    if not args.target:
        parser.print_help()
        return

    if args.swarm and args.safe_mode:
        parser.error("--safe-mode cannot be combined with --swarm")

    if args.swarm or args.phase or args.legacy_pipeline:
        try:
            gate = build_gate(args, args.output)
        except (ValueError, FileNotFoundError) as exc:
            parser.error(str(exc))
        if args.swarm:
            run_swarm_pipeline(
                args.target, args.output,
                agents=args.agents, rounds=args.rounds,
                per_round_seconds=args.per_round_seconds,
                concurrency=args.concurrency,
                seed_hosts=args.seed_host, allowed_ports=args.allowed_port,
                no_exploit=args.no_exploit, only_phase=args.phase,
                fast=args.fast, target_port=args.target_port,
                skip_nmap=args.skip_nmap or args.fast,
                skip_nuclei=args.skip_nuclei or args.fast,
                no_rea=args.no_rea, gate=gate, goal=args.goal,
                safe_mode=args.safe_mode,
            )
            return
        run_pentx(
            args.target,
            args.output,
            no_exploit=args.no_exploit,
            only_phase=args.phase,
            fast=args.fast,
            target_port=args.target_port,
            skip_nmap=args.skip_nmap or args.fast,
            skip_nuclei=args.skip_nuclei or args.fast,
            recon_rapid=args.recon_rapid,
            memory_mapping=args.memory_mapping,
            offensive=args.offensive,
            attacker_mindset=args.attacker_mindset,
            no_rea=args.no_rea,
            gate=gate,
            goal=args.goal,
            safe_mode=args.safe_mode,
        )
        return

    if args.super_audit and not args.operator_scope:
        parser.error("--super-audit requires at least one --operator-scope")

    try:
        session = resolve_session(args, store)
        workspace = Path(session.workspace)
        gate = build_gate(args, workspace)
        print(f"  [SESSION] {session.session_id} -> {workspace}")
        run_mission(
            args.target,
            workspace,
            gate=gate,
            goal=args.goal,
            max_iterations=args.max_iterations,
            stop_after_no_new=args.stop_after_no_new,
            budget_seconds=args.mission_budget,
            fresh=args.fresh,
            approve_plan=args.approve_plan,
            approve_actions=args.approve_action,
            autonomy=args.autonomy,
            session=session,
            session_root=store.root,
            session_name=args.session_name,
            super_audit=args.super_audit,
            data_policy=args.data_policy,
            no_exploit=args.no_exploit,
            safe_mode=args.safe_mode,
            fast=args.fast,
            skip_nmap=args.skip_nmap or args.fast,
            skip_nuclei=args.skip_nuclei or args.fast,
            no_rea=args.no_rea,
            scope=args.operator_scope if args.super_audit else None,
            excluded=args.exclude or None,
            target_port=args.target_port,
            wait_approval=args.wait_approval,
            approval_timeout=args.approval_timeout,
            approval_id=args.approval_id,
            skill_packs=args.skill_pack,
        )
    except (ValueError, FileNotFoundError) as exc:
        parser.error(str(exc))

if __name__=="__main__":
    main()
