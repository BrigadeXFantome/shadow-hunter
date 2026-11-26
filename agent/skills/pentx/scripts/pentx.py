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

Phases:
  1. Reconnaissance & OSINT   (subdomain, tech, nuclei quick, cloud, JS analysis)
  2. Deep Scanning            (nmap vuln, ffuf, nikto, service dependency maps)
  3. Vulnerability Assessment (sqli, lfi/xss/ssrf, headers, auth bypass, JWT, BL)
  4. Exploitation & PoC       (safe validation, privesc, lateral movement, data paths)
  5. Reporting                (HTML + Markdown + Executive Summary + Attack Surface)
"""

import sys, os, json, subprocess, argparse
from pathlib import Path
from urllib.parse import urlparse

# ensure scripts/lib is in path
SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
sys.path.insert(0, str(LIB_DIR))

from pentx_common import run_cmd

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
        out, _, _ = run_cmd(f"command -v {tool}", timeout=5)
        avail = "✅ AVAILABLE" if info["installed"] else "❌ MISSING"
        req = "[REQUIRED]" if info["required"] else "[optional]"
        print(f"  {tool:<14s} {avail} {req}")
    
    print("=" * 60)
    print("  Missing tools: auto-install with")
    print("    python3 lib/tool_manager.py auto")
    print("=" * 60)

def run_pentx(target, out_dir="output", no_exploit=False, only_phase=None, fast=False, 
              target_port=None, skip_nmap=False, skip_nuclei=False,
              recon_rapid=False, memory_mapping=False, offensive=False, 
              attacker_mindset=False, no_rea=False):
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

    def phase(n, label):
        return only_phase is None or int(only_phase)==n

    if phase(1, "recon"):
        print("\n" + "="*60)
        print("  PHASE 1: Reconnaissance & Asset Inventory")
        print("="*60)
        import phase_recon
        r1 = phase_recon.run(target, out_dir=out, base_url=base_url, no_rea=no_rea)

    if phase(2, "scan") and not skip_nmap:
        print("\n" + "="*60)
        print("  PHASE 2: Deep Scanning & Enumeration")
        print("="*60)
        import phase_scan
        # pass phase1 live.txt if available
        live_path = str(out/"phase1-recon/live.txt")
        r2 = phase_scan.run(target, out_dir=out, base_url=base_url,
                            phase1_live=live_path if Path(live_path).exists() else None)

    if phase(3, "vuln") and not skip_nuclei:
        print("\n" + "="*60)
        print("  PHASE 3: Vulnerability Assessment + Proof-of-Concept")
        print("="*60)
        import phase_vuln
        r3 = phase_vuln.run(target, out_dir=out, base_url=base_url)

    if phase(4, "exploit") and not no_exploit:
        print("\n" + "="*60)
        print("  PHASE 4: Exploitation & PoC Generation")
        print("="*60)
        import phase_exploit
        r4 = phase_exploit.run(target, out_dir=out, base_url=base_url)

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

def run_swarm_pipeline(target, out_dir="output", agents=4, rounds=3,
                       per_round_seconds=300, concurrency=8,
                       seed_hosts=None, allowed_ports=None,
                       no_exploit=False, only_phase=None, fast=False,
                       target_port=None, skip_nmap=False, skip_nuclei=False,
                       no_rea=False):
    """Run the 5-phase pipeline, then the coordinated swarm, then report.

    The swarm consumes Phase 1 artefacts (live hosts) as seed assets, claims
    work from a shared coverage ledger, correlates chains, and writes its
    findings into output/phase4-swarm/findings.jsonl so report_gen picks them up.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    print("\n" + "=" * 60)
    print("  Pentx SWARM — authorized multi-agent assessment")
    print(f"  Target: {target}")
    print(f"  Agents: {agents}  Rounds: {rounds}  Budget/round: {per_round_seconds}s")
    print("=" * 60)

    # Phase 1-4 first: gives the swarm real assets and probe targets.
    run_pentx(
        target, out_dir=str(out), no_exploit=no_exploit, only_phase=only_phase,
        fast=fast, target_port=target_port, skip_nmap=skip_nmap,
        skip_nuclei=skip_nuclei, no_rea=no_rea,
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

    from swarm.orchestrator import run_swarm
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

def main():
    parser = argparse.ArgumentParser(description="Pentx VAPT orchestrator")
    parser.add_argument("target", nargs='?', help="Target URL or host")
    parser.add_argument("output", nargs='?', default="output", help="Output directory")
    parser.add_argument("--phase", type=int, help="Run single phase (1-5)")
    parser.add_argument("--no-exploit", action="store_true", help="Skip Phase 4")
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
                        help="Run coordinated multi-agent swarm (authorized targets only)")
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
    # ── Safety / utility ──
    parser.add_argument("--safe-mode", action="store_true", help="Disable all active validation/exploitation")
    parser.add_argument("--check", action="store_true", help="Check tool availability")
    parser.add_argument("--report", help="Regenerate report from output dir")
    parser.add_argument("--tools", nargs='+', help="Tool manager commands: status|install|list|auto")
    parser.add_argument("--owscan", help="Run owscan standalone")
    parser.add_argument("--obscura", help="Run obscura fetch/render against a URL (if installed)")
    parser.add_argument("--timeout", type=int, default=300, help="Per-phase timeout")
    args = parser.parse_args()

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

    if args.obscura:
        try:
            from lib.obscura_wrapper import run_obscura_fetch
        except ImportError:
            sys.path.insert(0, str(LIB_DIR))
            from obscura_wrapper import run_obscura_fetch
        res = run_obscura_fetch(args.obscura, out_dir=args.output)
        print(json.dumps(res, indent=2, default=str))
        return

    if not args.target:
        parser.print_help()
        return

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
            no_rea=args.no_rea,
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
    )

if __name__=="__main__":
    main()
