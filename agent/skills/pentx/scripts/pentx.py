#!/usr/bin/env python3
"""
pentx.py — Main VAPT orchestrator CLI.
Runs all 5 phases, generates detailed report with PoC.

Usage:
  python3 pentx.py <target> [output-dir] [--no-exploit] [--phase N] [--fast]
  python3 pentx.py --check          # check available tools
  python3 pentx.py --report <dir>   # regenerate report only
  python3 pentx.py --tools status   # tool manager (onex)
  python3 pentx.py --owscan <url>   # run owscan only

Phases:
  1. Reconnaissance & OSINT  (subdomain, tech, nuclei quick)
  2. Deep Scanning           (nmap vuln, ffuf, nikto)
  3. Vuln Assessment + PoC   (sqlmap, LFI/XSS/SSRF probes, headers, TLS)
  4. Exploitation & PoC      (safe validation, PoC capture, auth checks)
  5. Reporting               (HTML + Markdown + Executive Summary)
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

def run_pentx(target, out_dir="output", no_exploit=False, only_phase=None, fast=False, target_port=None, skip_nmap=False, skip_nuclei=False):
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    print(f"\n{'='*60}")
    print(f"  Pentx VAPT — Target: {target}")
    print(f"  Output dir: {out.resolve()}")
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
        r1 = phase_recon.run(target, out_dir=out, base_url=base_url)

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
    parser.add_argument("--check", action="store_true", help="Check tool availability")
    parser.add_argument("--report", help="Regenerate report from output dir")
    parser.add_argument("--tools", nargs='+', help="Tool manager commands: status|install|list|auto")
    parser.add_argument("--owscan", help="Run owscan standalone")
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

    if not args.target:
        parser.print_help()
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
    )

if __name__=="__main__":
    main()
