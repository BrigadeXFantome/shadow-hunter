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

Observatory Options:
  observe --mission-dir DIR [--json] [--serve]  Read-only mission snapshot (optional local loopback console)
  command list|leases|lease acquire|lease release|run branch.resume  Operator command runtime CLI

Mandate Options:
  mandate init [--rotate] Create or rotate the local mandate signing key (~/.pentx/mandate.key, 0600)
  mandate create [--interactive] Create and sign a bounded mandate (~/.pentx/mandate.json)
  mandate status           Verify and print mandate status
  mandate amendments       List proposed/decided mandate amendments
  mandate approve ID       Approve and apply an amendment (re-signs the mandate)
  mandate reject ID --reason TEXT  Reject a proposed amendment
  mandate history          Show applied amendments from the signed mandate
  mandate window issue|status|revoke  Manage signed Tier 3 destructive windows
  mandate propose-extension HOST --justification TEXT  Propose a scope extension
  --mandate PATH           Signed mandate JSON (default: ~/.pentx/mandate.json)
  --mandate-key PATH       Mandate signing key (default: ~/.pentx/mandate.key)
  --gate-absent            Explicitly declare the mandate gate absent for this run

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
import network_policy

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
    mandate_path = getattr(args, "mandate", None)
    mandate_key_path = getattr(args, "mandate_key", None)
    gate_absent = bool(getattr(args, "gate_absent", False))
    if gate_absent and mandate_path:
        raise ValueError("--gate-absent cannot be combined with --mandate")
    gate = RiskGate(
        gate_policy=policy,
        operator_grant=_build_operator_grant(args),
        safe_mode=args.safe_mode,
        audit=GateAudit(audit_path),
        approval_ledger_path=str(Path(out) / "mission" / "approvals.jsonl"),
        mandate_path=mandate_path,
        mandate_key_path=mandate_key_path,
        gate_absent=gate_absent,
    )
    gate.validate_mandate()
    return gate


def _maybe_interactive_mandate(args):
    """Run the mandate questionnaire on a TTY when no mandate exists yet."""

    if getattr(args, "gate_absent", False):
        return
    from mandate import MandateError, init_key, resolve_key_path, resolve_mandate_path
    from mandate_wizard import MandateWizardCancelled, create_mandate_interactive

    mandate_path = resolve_mandate_path(getattr(args, "mandate", None))
    if mandate_path.exists():
        return
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return
    print(f"  [MANDATE] aucun mandat trouvé à {mandate_path}")
    try:
        answer = input("Créer le mandat maintenant avec le questionnaire ? [Y/n]: ")
    except EOFError:
        return
    if answer.strip().lower() in ("n", "no", "non"):
        return
    key_path = resolve_key_path(getattr(args, "mandate_key", None))
    try:
        if not key_path.exists():
            init_key(getattr(args, "mandate_key", None))
        create_mandate_interactive(
            key_path=getattr(args, "mandate_key", None),
            mandate_path=mandate_path,
            gate_policy_path=getattr(args, "gate_policy", None),
            defaults={
                "goal": getattr(args, "goal", "RECON"),
                "operator": getattr(args, "operator_id", "operator"),
            },
        )
    except (MandateError, MandateWizardCancelled, OSError, ValueError) as exc:
        print(f"  [MANDATE] création interactive impossible: {exc}", file=sys.stderr)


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
                skip_nuclei=skip_nuclei,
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


def load_compensation_plan_file(path):
    """Load a compensation plan or action-id -> plan mapping from JSON."""
    import json

    plan_path = Path(path)
    if not plan_path.exists():
        raise FileNotFoundError(f"compensation plan not found: {plan_path}")
    try:
        data = json.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid compensation plan file: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("compensation plan file must contain a JSON object")
    if isinstance(data.get("plans"), dict):
        return data["plans"]
    if "compensation_id" in data and "action_id" in data:
        action_id = str(data.get("action_id", "")).strip().upper()
        if not action_id:
            raise ValueError("compensation plan action_id must be non-empty")
        return {action_id: data}
    return data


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
                approval_id=None, skill_packs=None, retention_config=None,
                config_path=None, compensation_controller=None,
                compensation_plans=None, compensation_plan=None,
                engagement_mode=None):
    """Run the execution-centric mission controller + OODA loop."""
    from mission import MissionController

    if compensation_plan is not None and compensation_plans is not None:
        raise ValueError(
            "compensation_plan and compensation_plans are mutually exclusive"
        )
    resolved_plans = (
        compensation_plans
        if compensation_plans is not None
        else compensation_plan
    )
    if isinstance(resolved_plans, (str, Path)):
        resolved_plans = load_compensation_plan_file(resolved_plans)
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
        retention_config=retention_config,
        config_path=config_path,
        compensation_controller=compensation_controller,
        compensation_plans=resolved_plans,
        engagement_mode=engagement_mode,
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


def _parse_ttl_seconds(value):
    text = str(value or "").strip().lower()
    if not text:
        raise ValueError("--ttl must not be empty")
    try:
        return float(text)
    except ValueError:
        pass
    unit = text[-1]
    try:
        amount = float(text[:-1])
    except ValueError as exc:
        raise ValueError(f"invalid --ttl duration: {value}") from exc
    factors = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if unit not in factors or amount <= 0:
        raise ValueError(f"invalid --ttl duration: {value}")
    return amount * factors[unit]


def _split_cli_values(values):
    items = []
    for raw in values or []:
        for part in str(raw).split(","):
            text = part.strip()
            if text:
                items.append(text)
    return items


def _window_cli_store(args, mandate_id=None):
    from destructive_window import WindowStore

    store_arg = getattr(args, "store", None)
    if store_arg:
        candidate = Path(store_arg).expanduser()
        if candidate.exists() and candidate.is_dir():
            if not mandate_id:
                raise ValueError("mandate_id is required for a store directory")
            return WindowStore(candidate, mandate_id=str(mandate_id))
        return WindowStore(candidate)
    if not mandate_id:
        raise ValueError("mandate_id is required to resolve the window store")
    window_dir = getattr(args, "window_dir", None)
    return WindowStore(
        mandate_id=str(mandate_id),
        base_dir=Path(window_dir).expanduser() if window_dir else None,
    )


def _run_mandate_window_cli(args):
    import json

    from destruction_policy import DestructionPolicyError, coerce_destruction_policy
    from destructive_window import (
        DestructiveWindowError,
        create_destructive_window,
    )
    from mandate import (
        MandateError,
        load_mandate,
        resolve_mandate_path,
        verify_mandate,
    )

    action = args.window_command
    mandate_path = resolve_mandate_path(getattr(args, "mandate_file", None))
    try:
        if action == "issue":
            raw = load_mandate(mandate_path)
            policy = coerce_destruction_policy(args.destruction_policy)
            policy_hash = args.policy_hash
            if not policy_hash:
                from risk_engine import RiskManager
                from risk_gate import compute_policy_hash, load_gate_policy

                gate_policy = (
                    load_gate_policy(args.gate_policy)
                    if args.gate_policy
                    else None
                )
                policy_hash = compute_policy_hash(gate_policy, RiskManager(), policy)
            verified = verify_mandate(
                raw,
                key_path=args.key_file,
                policy_hash=policy_hash,
            )
            targets = _split_cli_values(args.targets)
            actions = _split_cli_values(args.actions)
            if not targets:
                raise ValueError("at least one --target is required")
            if not actions:
                raise ValueError("at least one --action is required")
            theme = args.theme
            if not theme:
                constraints = verified.tier_limits.get("destructive_window") or {}
                themes = constraints.get("allowed_themes") or list(
                    policy.window_limits.allowed_themes
                )
                theme = themes[0] if themes else "authorized-lab-validation"
            ttl_seconds = None
            if args.ttl is not None and args.expires_at is None:
                ttl_seconds = _parse_ttl_seconds(args.ttl)
            store = _window_cli_store(args, verified.mandate_id)
            signed = create_destructive_window(
                verified,
                key_path=args.key_file,
                theme=theme,
                targets=targets,
                actions=actions,
                not_before=args.not_before,
                expires_at=args.expires_at,
                ttl_seconds=ttl_seconds,
                use_limit=args.use_limit,
                window_id=args.window_id,
                destruction_policy=policy,
                policy_hash=policy_hash,
                store=store,
                actor=args.actor,
            )
            summary = dict(signed)
            summary.update(
                {
                    "status": "issued",
                    "window": signed,
                    "store_path": str(store.path),
                    "mandate_file": str(mandate_path),
                }
            )
            if args.json:
                print(json.dumps(summary, sort_keys=True))
            else:
                print(f"Signed window {signed['window_id']} issued at {store.path}")
                print(f"mandate_id: {signed['mandate_id']}")
                print(f"theme: {signed['theme']}")
                print(f"targets: {', '.join(signed['targets'])}")
                print(f"actions: {', '.join(signed['actions'])}")
                print(f"valid: {signed['not_before']} .. {signed['expires_at']}")
                print(json.dumps(signed, sort_keys=True))
            return 0

        if action == "status":
            store_arg = getattr(args, "store", None)
            candidate = Path(store_arg).expanduser() if store_arg else None
            if candidate is not None and not (
                candidate.exists() and candidate.is_dir()
            ):
                store = _window_cli_store(args, None)
            else:
                raw = load_mandate(mandate_path)
                mandate_id = str(raw.get("mandate_id", "") or "")
                if not mandate_id:
                    raise ValueError("mandate file does not contain mandate_id")
                store = _window_cli_store(args, mandate_id)
            window_id = args.window_id_opt or args.window_id
            result = (
                store.window_status(window_id)
                if window_id
                else store.list_windows()
            )
            if args.json:
                print(json.dumps(result, sort_keys=True))
            elif isinstance(result, list):
                if not result:
                    print("No destructive windows.")
                for item in result:
                    print(
                        f"{item.get('window_id')} [{item.get('status')}] "
                        f"theme={item.get('theme', '')} "
                        f"used={item.get('used_count')}/{item.get('use_limit')}"
                    )
            else:
                print(
                    f"{result.get('window_id')} [{result.get('status')}] "
                    f"theme={result.get('theme', '')} "
                    f"used={result.get('used_count')}/{result.get('use_limit')}"
                )
                print(f"store_path: {result.get('store_path', '')}")
            return 0

        if action == "revoke":
            store_arg = getattr(args, "store", None)
            candidate = Path(store_arg).expanduser() if store_arg else None
            if candidate is not None and not (
                candidate.exists() and candidate.is_dir()
            ):
                store = _window_cli_store(args, None)
            else:
                raw = load_mandate(mandate_path)
                mandate_id = str(raw.get("mandate_id", "") or "")
                if not mandate_id:
                    raise ValueError("mandate file does not contain mandate_id")
                store = _window_cli_store(args, mandate_id)
            result = store.revoke(
                args.window_id,
                actor=args.actor,
                reason=args.reason,
            )
            if args.json:
                print(json.dumps(result, sort_keys=True))
            else:
                print(
                    f"Window {result.get('window_id')} revoked "
                    f"reason={result.get('revocation_reason', '')}"
                )
            return 0
    except (
        DestructiveWindowError,
        MandateError,
        DestructionPolicyError,
        ValueError,
        OSError,
    ) as exc:
        print(f"pentx mandate: {exc}", file=sys.stderr)
        return 1
    return 1


def run_mandate_cli(argv):
    """Manage the local mandate signing key, mandates, and amendments."""
    import json
    import os

    from mandate import (
        DEFAULT_TTL_SECONDS,
        MandateError,
        MandateMalformed,
        MandateMissing,
        create_mandate,
        init_key,
        load_mandate,
        resolve_key_path,
        resolve_mandate_path,
        save_mandate,
        verify_mandate,
    )
    from mandate_evolution import (
        AmendmentStore,
        apply_amendment,
        authorize_amendment,
        propose_budget_adjustment,
        propose_scope_exclusion,
        propose_scope_extension,
        propose_tier_escalation,
        reject_amendment,
    )

    parser = argparse.ArgumentParser(
        prog="pentx mandate",
        description="Manage local pentx mandates",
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

    create_cmd = commands.add_parser(
        "create",
        help="create and sign a bounded mandate JSON file",
    )
    create_cmd.add_argument(
        "--mandate-file",
        "--output",
        "-o",
        dest="mandate_file",
        default=None,
        help="mandate JSON path (default: ~/.pentx/mandate.json)",
    )
    create_cmd.add_argument("--key-file", default=None, help=argparse.SUPPRESS)
    create_cmd.add_argument(
        "--interactive",
        action="store_true",
        help="run the operator mandate questionnaire and sign the sheet",
    )
    create_cmd.add_argument(
        "--answers-file",
        default=None,
        help="JSON file of questionnaire answers (non-interactive form)",
    )
    create_cmd.add_argument(
        "--operator",
        default=os.environ.get("USER", "operator") or "operator",
        help="operator identity recorded in the mandate",
    )
    create_cmd.add_argument("--goal", default="RECON", help="authorized objective")
    create_cmd.add_argument(
        "--scope",
        "--scope-root",
        dest="scope_roots",
        action="append",
        default=[],
        help="authorized scope root (repeatable)",
    )
    create_cmd.add_argument(
        "--passive-scope",
        dest="passive_scope_roots",
        action="append",
        default=[],
        help="scope root restricted to passive mode (repeatable)",
    )
    create_cmd.add_argument(
        "--ephemeral-scope",
        dest="ephemeral_scope_roots",
        action="append",
        default=[],
        help="ephemeral Tier 3 scope root (repeatable)",
    )
    create_cmd.add_argument("--max-tier", type=int, default=2)
    create_cmd.add_argument("--requests", type=int, default=200)
    create_cmd.add_argument("--concurrency", type=int, default=2)
    create_cmd.add_argument("--detection-score-max", type=float, default=0.8)
    create_cmd.add_argument(
        "--ttl",
        default=None,
        help="lifetime duration (e.g. 8h, 30m, 3600); default 8h",
    )
    create_cmd.add_argument("--expires-at", default=None, help="UTC ISO expiry")
    create_cmd.add_argument("--mission-id", default=None)
    create_cmd.add_argument("--mandate-id", default=None)
    create_cmd.add_argument("--plan-hash", default=None)
    create_cmd.add_argument("--policy-version", default="gate-policy-1.0")
    create_cmd.add_argument("--policy-hash", default=None)
    create_cmd.add_argument("--gate-policy", default=None)
    create_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    status_cmd = commands.add_parser(
        "status",
        help="verify and print mandate status",
    )
    status_cmd.add_argument(
        "--mandate-file",
        "--file",
        "-f",
        dest="mandate_file",
        default=None,
        help="mandate JSON path (default: ~/.pentx/mandate.json)",
    )
    status_cmd.add_argument("--key-file", default=None, help=argparse.SUPPRESS)
    status_cmd.add_argument("--gate-policy", default=None)
    status_cmd.add_argument("--policy-hash", default=None)
    status_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    amendments_cmd = commands.add_parser(
        "amendments",
        help="list proposed and decided mandate amendments",
    )
    amendments_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    amendments_cmd.add_argument(
        "--status",
        choices=["proposed", "approved", "rejected", "applied"],
        default=None,
    )
    amendments_cmd.add_argument("--store", default=None, help=argparse.SUPPRESS)
    amendments_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    history_cmd = commands.add_parser(
        "history",
        help="show applied amendments embedded in the signed mandate",
    )
    history_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    history_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    approve_cmd = commands.add_parser(
        "approve",
        help="approve an amendment, re-sign the mandate, and persist it",
    )
    approve_cmd.add_argument("amendment_id")
    approve_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    approve_cmd.add_argument("--key-file", default=None, help=argparse.SUPPRESS)
    approve_cmd.add_argument("--reason", default="")
    approve_cmd.add_argument("--store", default=None, help=argparse.SUPPRESS)
    approve_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    reject_cmd = commands.add_parser(
        "reject",
        help="reject a proposed amendment",
    )
    reject_cmd.add_argument("amendment_id")
    reject_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    reject_cmd.add_argument("--reason", required=True)
    reject_cmd.add_argument("--store", default=None, help=argparse.SUPPRESS)
    reject_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    extension_cmd = commands.add_parser(
        "propose-extension",
        help="propose adding a scope root or ephemeral root",
    )
    extension_cmd.add_argument("value")
    extension_cmd.add_argument(
        "--mode",
        choices=["active", "passive", "contextual"],
        default="active",
    )
    extension_cmd.add_argument("--ephemeral", action="store_true")
    extension_cmd.add_argument("--justification", required=True)
    extension_cmd.add_argument("--notes", default="")
    extension_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    extension_cmd.add_argument("--store", default=None, help=argparse.SUPPRESS)
    extension_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    tier_cmd = commands.add_parser(
        "propose-tier",
        help="propose raising the mandate maximum tier",
    )
    tier_cmd.add_argument("max_tier", type=int)
    tier_cmd.add_argument("--justification", required=True)
    tier_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    tier_cmd.add_argument("--store", default=None, help=argparse.SUPPRESS)
    tier_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    budget_cmd = commands.add_parser(
        "propose-budget",
        help="propose adjusting mandate budget limits",
    )
    budget_cmd.add_argument("--requests", type=int, default=None)
    budget_cmd.add_argument("--concurrency", type=int, default=None)
    budget_cmd.add_argument("--detection-score-max", type=float, default=None)
    budget_cmd.add_argument("--justification", required=True)
    budget_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    budget_cmd.add_argument("--store", default=None, help=argparse.SUPPRESS)
    budget_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    exclude_cmd = commands.add_parser(
        "propose-exclude",
        help="propose excluding a host or network from scope",
    )
    exclude_cmd.add_argument("value")
    exclude_cmd.add_argument("--reason", default="")
    exclude_cmd.add_argument("--justification", default=None)
    exclude_cmd.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    exclude_cmd.add_argument("--store", default=None, help=argparse.SUPPRESS)
    exclude_cmd.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    window_cmd = commands.add_parser(
        "window",
        help="issue, inspect, and revoke signed destructive windows",
    )
    window_sub = window_cmd.add_subparsers(dest="window_command", required=True)

    window_issue = window_sub.add_parser(
        "issue",
        help="sign and store a bounded Tier 3 destructive window",
    )
    window_issue.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    window_issue.add_argument("--key-file", default=None, help=argparse.SUPPRESS)
    window_issue.add_argument("--theme", default=None)
    window_issue.add_argument(
        "--target", "--targets", dest="targets", action="append", default=[]
    )
    window_issue.add_argument(
        "--action", "--actions", dest="actions", action="append", default=[]
    )
    window_issue.add_argument("--window-id", default=None)
    window_issue.add_argument(
        "--not-before", "--start", dest="not_before", default=None
    )
    window_issue.add_argument(
        "--expires-at", "--end", dest="expires_at", default=None
    )
    window_issue.add_argument("--ttl", default=None)
    window_issue.add_argument("--use-limit", type=int, default=1)
    window_issue.add_argument("--store", default=None)
    window_issue.add_argument("--window-dir", default=None)
    window_issue.add_argument("--policy-hash", default=None)
    window_issue.add_argument("--gate-policy", default=None)
    window_issue.add_argument(
        "--destruction-policy", "--policy", dest="destruction_policy", default=None
    )
    window_issue.add_argument("--actor", default="operator")
    window_issue.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    window_status = window_sub.add_parser(
        "status",
        help="show one or all stored destructive windows",
    )
    window_status.add_argument("window_id", nargs="?", default=None)
    window_status.add_argument("--window-id", dest="window_id_opt", default=None)
    window_status.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    window_status.add_argument("--store", default=None)
    window_status.add_argument("--window-dir", default=None)
    window_status.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    window_revoke = window_sub.add_parser(
        "revoke",
        help="revoke a stored destructive window",
    )
    window_revoke.add_argument("window_id")
    window_revoke.add_argument("--reason", default="operator_revoked")
    window_revoke.add_argument("--actor", default="operator")
    window_revoke.add_argument(
        "--mandate-file", "--file", "-f", dest="mandate_file", default=None
    )
    window_revoke.add_argument("--store", default=None)
    window_revoke.add_argument("--window-dir", default=None)
    window_revoke.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    args = parser.parse_args(argv)
    if args.command == "window":
        return _run_mandate_window_cli(args)

    if args.command == "init":
        try:
            path = init_key(args.key_file, rotate=args.rotate)
        except (MandateError, OSError) as exc:
            print(f"pentx mandate: {exc}", file=sys.stderr)
            return 1
        print(f"Mandate signing key ready at {path} (mode 0600)")
        return 0

    if args.command == "create":
        interactive = bool(args.interactive) or (
            args.answers_file is None
            and not args.scope_roots
            and not args.passive_scope_roots
            and not args.ephemeral_scope_roots
            and sys.stdin.isatty()
        )
        try:
            if interactive:
                from mandate_wizard import create_mandate_interactive

                if not resolve_key_path(args.key_file).exists():
                    init_key(args.key_file)
                payload, target = create_mandate_interactive(
                    key_path=args.key_file,
                    mandate_path=args.mandate_file,
                    gate_policy_path=args.gate_policy,
                    policy_hash=args.policy_hash,
                    defaults={
                        "goal": args.goal,
                        "operator": args.operator,
                    },
                )
            elif args.answers_file:
                from mandate_wizard import build_mandate_from_answers

                answers = json.loads(
                    Path(args.answers_file).read_text(encoding="utf-8")
                )
                if not isinstance(answers, dict):
                    raise ValueError("answers file must contain a JSON object")
                payload = build_mandate_from_answers(
                    answers,
                    key_path=args.key_file,
                    policy_hash=args.policy_hash,
                    gate_policy_path=args.gate_policy,
                )
                target = save_mandate(payload, resolve_mandate_path(args.mandate_file))
            else:
                roots = []
                for raw in args.scope_roots:
                    roots.append({"value": raw, "mode": "active", "ephemeral": False})
                for raw in args.passive_scope_roots:
                    roots.append({"value": raw, "mode": "passive", "ephemeral": False})
                for raw in args.ephemeral_scope_roots:
                    roots.append({"value": raw, "mode": "active", "ephemeral": True})
                if not roots:
                    raise ValueError("at least one --scope root is required")
                policy_hash = args.policy_hash
                if not policy_hash:
                    from risk_engine import RiskManager
                    from risk_gate import compute_policy_hash, load_gate_policy

                    policy = (
                        load_gate_policy(args.gate_policy)
                        if args.gate_policy
                        else None
                    )
                    policy_hash = compute_policy_hash(policy, RiskManager())
                ttl_seconds = None
                if args.expires_at is None:
                    ttl_seconds = (
                        _parse_ttl_seconds(args.ttl)
                        if args.ttl is not None
                        else float(DEFAULT_TTL_SECONDS)
                    )
                payload = create_mandate(
                    key_path=args.key_file,
                    operator=args.operator,
                    goal=args.goal,
                    scope_roots=roots,
                    tier_limits={"max_tier": args.max_tier},
                    budget={
                        "requests": args.requests,
                        "concurrency": args.concurrency,
                        "detection_score_max": args.detection_score_max,
                    },
                    policy_hash=policy_hash,
                    policy_version=args.policy_version,
                    plan_hash=args.plan_hash,
                    mission_id=args.mission_id,
                    mandate_id=args.mandate_id,
                    expires_at=args.expires_at,
                    ttl_seconds=ttl_seconds,
                )
                target = save_mandate(
                    payload, resolve_mandate_path(args.mandate_file)
                )
        except (MandateError, ValueError, OSError) as exc:
            print(f"pentx mandate: {exc}", file=sys.stderr)
            return 1
        summary = {
            "status": "created",
            "mandate_file": str(target),
            "mandate_id": payload["mandate_id"],
            "mission_id": payload["mission_id"],
            "operator": payload["operator"],
            "goal": payload["goal"],
            "expires_at": payload["expires_at"],
            "policy_version": payload["policy_version"],
            "policy_hash": payload["policy_hash"],
            "scope_roots": [
                item.get("value") for item in payload.get("scope_roots", [])
            ],
            "scope_exclusions": payload.get("scope_exclusions", []),
            "autonomy": payload.get("autonomy", {}),
        }
        if args.json:
            print(json.dumps(summary, sort_keys=True))
        else:
            print(f"Mandate created at {target}")
            print(f"mandate_id: {payload['mandate_id']}")
            print(f"mission_id: {payload['mission_id']}")
            print(f"expires_at: {payload['expires_at']}")
            print(f"policy_hash: {payload['policy_hash']}")
        return 0

    if args.command == "status":
        mandate_path = resolve_mandate_path(args.mandate_file)
        try:
            raw = load_mandate(mandate_path)
            policy_hash = args.policy_hash
            if not policy_hash:
                from risk_engine import RiskManager
                from risk_gate import compute_policy_hash, load_gate_policy

                policy = (
                    load_gate_policy(args.gate_policy)
                    if args.gate_policy
                    else None
                )
                policy_hash = compute_policy_hash(policy, RiskManager())
            verified = verify_mandate(
                raw,
                key_path=args.key_file,
                policy_hash=policy_hash,
            )
        except (MandateError, ValueError, OSError) as exc:
            status = (
                "awaiting_mandate"
                if isinstance(exc, MandateMissing)
                else "mandate_invalid"
            )
            detail = str(exc)
            if args.json:
                print(
                    json.dumps(
                        {"status": status, "mandate_file": str(mandate_path), "error": detail},
                        sort_keys=True,
                    )
                )
            else:
                print(f"Mandate status: {status}", file=sys.stderr)
                print(f"  {detail}", file=sys.stderr)
            return 1
        summary = {
            "status": "active",
            "mandate_file": str(mandate_path),
            "mandate_id": verified.mandate_id,
            "mission_id": verified.mission_id,
            "operator": verified.operator,
            "goal": verified.goal,
            "expires_at": verified.expires_at,
            "policy_version": verified.policy_version,
            "policy_hash": verified.policy_hash,
            "max_tier": verified.tier_limits.get("max_tier"),
            "budget": dict(verified.budget),
            "scope_exclusions": list(verified.scope_exclusions),
            "autonomy": dict(verified.autonomy),
            "amendments_count": len(verified.amendments),
        }
        if args.json:
            print(json.dumps(summary, sort_keys=True))
        else:
            print("Mandate status: active")
            print(f"mandate_file: {mandate_path}")
            print(f"mandate_id: {verified.mandate_id}")
            print(f"mission_id: {verified.mission_id}")
            print(f"operator: {verified.operator}")
            print(f"goal: {verified.goal}")
            print(f"expires_at: {verified.expires_at}")
            print(f"policy_version: {verified.policy_version}")
            print(f"policy_hash: {verified.policy_hash}")
            print(f"max_tier: {verified.tier_limits.get('max_tier')}")
            print(f"budget: {json.dumps(verified.budget, sort_keys=True)}")
            print(f"amendments: {len(verified.amendments)}")
        return 0

    if args.command == "amendments":
        try:
            store = AmendmentStore(args.store, mandate_path=args.mandate_file)
            items = store.list(args.status)
        except (MandateError, OSError) as exc:
            print(f"pentx mandate: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(items, sort_keys=True))
        elif not items:
            print("No amendments.")
        else:
            for item in items:
                print(
                    f"{item.get('amendment_id')} [{item.get('status')}] "
                    f"{item.get('type')} target={item.get('target', '')} "
                    f"justification={item.get('justification', '')}"
                )
        return 0

    if args.command == "history":
        mandate_path = resolve_mandate_path(args.mandate_file)
        try:
            raw = load_mandate(mandate_path)
        except (MandateError, OSError) as exc:
            print(f"pentx mandate: {exc}", file=sys.stderr)
            return 1
        items = list(raw.get("amendments", []) or [])
        if args.json:
            print(json.dumps(items, sort_keys=True))
        elif not items:
            print("No applied amendments.")
        else:
            for item in items:
                print(
                    f"{item.get('amendment_id')} [{item.get('status')}] "
                    f"{item.get('type')} target={item.get('target', '')} "
                    f"decided_by={item.get('decided_by', '')}"
                )
        return 0

    if args.command == "approve":
        mandate_path = resolve_mandate_path(args.mandate_file)
        try:
            store = AmendmentStore(args.store, mandate_path=args.mandate_file)
            amendment = store.get(args.amendment_id)
            if amendment is None:
                raise MandateMalformed(
                    f"amendment not found: {args.amendment_id}"
                )
            raw = load_mandate(mandate_path)
            verify_mandate(
                raw,
                key_path=args.key_file,
                policy_hash=raw["policy_hash"],
            )
            approved = authorize_amendment(
                raw,
                amendment,
                decided_by="operator",
                reason=args.reason,
            )
            signed = apply_amendment(
                raw,
                approved,
                key_path=args.key_file,
                persist_path=mandate_path,
            )
            applied_record = signed["amendments"][-1]
            store.update(applied_record)
        except (MandateError, ValueError, OSError) as exc:
            print(f"pentx mandate: {exc}", file=sys.stderr)
            return 1
        summary = {
            "status": "applied",
            "amendment_id": applied_record["amendment_id"],
            "type": applied_record.get("type", ""),
            "target": applied_record.get("target", ""),
            "mandate_file": str(mandate_path),
            "mandate_id": signed["mandate_id"],
            "nonce": signed["nonce"],
        }
        if args.json:
            print(json.dumps(summary, sort_keys=True))
        else:
            print(
                f"Amendment {summary['amendment_id']} applied; mandate re-signed "
                f"(nonce {summary['nonce']})"
            )
        return 0

    if args.command == "reject":
        try:
            store = AmendmentStore(args.store, mandate_path=args.mandate_file)
            amendment = store.get(args.amendment_id)
            if amendment is None:
                raise MandateMalformed(
                    f"amendment not found: {args.amendment_id}"
                )
            rejected = reject_amendment(
                amendment,
                reason=args.reason,
                decided_by="operator",
            )
            store.update(rejected)
        except (MandateError, OSError) as exc:
            print(f"pentx mandate: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(rejected, sort_keys=True))
        else:
            print(f"Amendment {rejected['amendment_id']} rejected")
        return 0

    if args.command in (
        "propose-extension",
        "propose-tier",
        "propose-budget",
        "propose-exclude",
    ):
        try:
            raw = load_mandate(resolve_mandate_path(args.mandate_file))
            if args.command == "propose-extension":
                proposal = propose_scope_extension(
                    raw,
                    args.value,
                    mode=args.mode,
                    ephemeral=args.ephemeral,
                    justification=args.justification,
                    notes=args.notes,
                )
            elif args.command == "propose-tier":
                proposal = propose_tier_escalation(
                    raw,
                    args.max_tier,
                    justification=args.justification,
                )
            elif args.command == "propose-budget":
                proposal = propose_budget_adjustment(
                    raw,
                    requests=args.requests,
                    concurrency=args.concurrency,
                    detection_score_max=args.detection_score_max,
                    justification=args.justification,
                )
            else:
                proposal = propose_scope_exclusion(
                    raw,
                    args.value,
                    reason=args.reason,
                    justification=args.justification,
                )
            store = AmendmentStore(args.store, mandate_path=args.mandate_file)
            stored = store.add(proposal)
        except (MandateError, ValueError, OSError) as exc:
            print(f"pentx mandate: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(stored, sort_keys=True))
        else:
            print(
                f"Amendment proposed: {stored['amendment_id']} "
                f"[{stored['type']}] target={stored.get('target', '')}"
            )
            print(f"Approve with: pentx mandate approve {stored['amendment_id']}")
        return 0
    return 1

def run_observe_cli(argv):
    """Read-only mission observatory snapshot and optional loopback console."""
    from observation_cli import main as observation_main

    return observation_main(argv)


def run_mode_cli(argv):
    """Operator-only prepare/analyze/commit workflow for autonomy mode switches."""
    from mode_cli import run_mode_cli as mode_main

    return mode_main(argv)


def run_notifications_cli(argv):
    """Inspect and acknowledge durable mission notifications."""
    from mode_cli import run_notifications_cli as notifications_main

    return notifications_main(argv)


def run_command_cli(argv):
    """Inspect and execute closed pilot commands with durable leases."""
    from command_cli import run_command_cli as command_main

    return command_main(argv)


def run_storage_cli(argv):
    """Inspect retention configuration and run audited storage maintenance."""
    from storage_cli import run_storage_cli as storage_main

    return storage_main(argv)


def _main_impl():
    if len(sys.argv) > 1 and sys.argv[1] == "observe":
        status = run_observe_cli(sys.argv[2:])
        if status:
            raise SystemExit(status)
        return
    if len(sys.argv) > 1 and sys.argv[1] == "command":
        status = run_command_cli(sys.argv[2:])
        if status:
            raise SystemExit(status)
        return
    if len(sys.argv) > 1 and sys.argv[1] == "storage":
        status = run_storage_cli(sys.argv[2:])
        if status:
            raise SystemExit(status)
        return
    if len(sys.argv) > 1 and sys.argv[1] == "mode":
        status = run_mode_cli(sys.argv[2:])
        if status:
            raise SystemExit(status)
        return
    if len(sys.argv) > 1 and sys.argv[1] == "notifications":
        status = run_notifications_cli(sys.argv[2:])
        if status:
            raise SystemExit(status)
        return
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
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Manage local credentials:\n"
            "  python3 pentx.py auth init [--rotate]\n"
            "  python3 pentx.py mandate init [--rotate]\n"
            "  python3 pentx.py mandate create --scope HOST\n"
            "Operator mode switches:\n"
            "  python3 pentx.py mode prepare|analyze|commit\n"
            "Notifications:\n"
            "  python3 pentx.py notifications list|ack|ack-all\n"
            "Operator commands:\n"
            "  python3 pentx.py command list|leases|lease acquire|lease release|run branch.resume\n"
            "Storage retention:\n"
            "  python3 pentx.py storage status|compact|prune\n"
            "Read-only snapshot:\n"
            "  python3 pentx.py observe --mission-dir DIR [--json] [--serve]"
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
    parser.add_argument("--compensation-plan", metavar="FILE",
                        help="JSON compensation plan file or action-id -> plan mapping")
    parser.add_argument("--engagement-mode", "--impact-profile",
                        dest="engagement_mode",
                        choices=["client", "internal", "adhoc", "lab", "ctf"],
                        help="Explicit engagement mode; lab/ctf are the temporary Lot 0 compensation exception profile")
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
    mandate_group = parser.add_mutually_exclusive_group()
    mandate_group.add_argument("--mandate", help="Path to signed mandate JSON (default: ~/.pentx/mandate.json)")
    mandate_group.add_argument(
        "--gate-absent",
        action="store_true",
        help="Explicitly declare no mandate gate for this run (audited as GateAbsent)",
    )
    parser.add_argument("--mandate-key", help="Path to mandate signing key (default: ~/.pentx/mandate.key)")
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
    network_group = parser.add_mutually_exclusive_group()
    network_group.add_argument(
        "--offline",
        action="store_true",
        help="Block all network access and subprocess execution (opt-in)",
    )
    network_group.add_argument(
        "--loopback-only",
        action="store_true",
        help="Allow only loopback Python networking; block external access and subprocesses (opt-in)",
    )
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
        status = tm_main(args.tools)
        if status:
            raise SystemExit(status)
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

    _maybe_interactive_mandate(args)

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
        compensation_plans = (
            load_compensation_plan_file(args.compensation_plan)
            if args.compensation_plan
            else None
        )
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
            compensation_plans=compensation_plans,
            engagement_mode=args.engagement_mode,
        )
    except (ValueError, FileNotFoundError) as exc:
        parser.error(str(exc))


def _network_mode_from_argv(argv):
    mode = network_policy.NORMAL
    for token in argv:
        if token == "--":
            break
        if not token.startswith("--") or "=" in token:
            continue
        if "--offline".startswith(token):
            return network_policy.OFFLINE
        if "--loopback-only".startswith(token):
            mode = network_policy.LOOPBACK_ONLY
    return mode


def main():
    mode = _network_mode_from_argv(sys.argv[1:])
    with network_policy.network_policy(mode):
        return _main_impl()


if __name__=="__main__":
    main()
