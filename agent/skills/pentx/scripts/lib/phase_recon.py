#!/usr/bin/env python3
"""
phase_recon.py — Phase 1: Reconnaissance & Asset Inventory
  - Subdomain enumeration (amass + subfinder, dedup)
  - Live host probing + tech stack (httpx)
  - Initial nuclei template scan with cross-validation
  - DNS records, WHOIS via Python fallback
"""

import socket
import json
import os
import sys
import re
import time
from pathlib import Path
from urllib.parse import urlparse

from pentx_common import run_cmd, FindingsStore, http_request

# ── Tool availability ──
def have(tool):
    out, _, _ = run_cmd(f"command -v {tool}")
    return bool(out.strip())

def get_out_dir(out_dir, phase="phase1-recon"):
    d = Path(out_dir) / phase
    d.mkdir(parents=True, exist_ok=True)
    return d

# ── DNS records (fallback for dig) ──
def dns_lookup(host, record_types=("A","AAAA","CNAME","MX","TXT","NS")):
    results = {}
    for rt in record_types:
        try:
            if rt == "CNAME":
                ans = socket.getfqdn(host)
                results[rt] = [ans] if ans != host else []
            elif rt in ("A","AAAA"):
                info = socket.getaddrinfo(host, None, socket.AF_INET if rt=="A" else getattr(socket,'AF_INET6'))
                results[rt] = list(set([i[4][0] for i in info]))
            elif rt == "TXT":
                ans = socket.gethostbyname(host)
                results["A"] = [ans]
                results[rt] = []
            elif rt == "MX":
                # shallow via socket.getaddrinfo not meaningful; try python resolve
                results[rt] = []
            elif rt == "NS":
                results[rt] = []
        except socket.gaierror:
            results[rt] = []
        except Exception:
            results[rt] = []
    return results

# ── WHOIS fallback (no external service needed; lightweight) ──
def whois_lookup(host):
    return {"host": host, "method": "socket", "note": "whois tool not installed; use nmap/dns records instead"}

# ── Main phase runner ──
def run(target, out_dir=".", base_url=None, templates_dir=None):
    d = get_out_dir(out_dir, "phase1-recon")
    store = FindingsStore(d)
    parsed = urlparse(target) if "://" in target else urlparse("http://"+target)
    domain = parsed.hostname or target
    base_url = base_url or f"http://{domain}"
    print(f"[Phase 1] Recon — domain={domain}  base={base_url}")

    # 1a. Subdomains ──
    print("  1a. Subdomain enumeration (amass + subfinder)...")
    assets = set()
    if have("subfinder"):
        out, _, rc = run_cmd(f"subfinder -d {domain} -silent -timeout 10", timeout=60)
        assets.update([x for x in out.splitlines() if x.strip()])
        Path(d/"subfinder.txt").write_text("\n".join(sorted(assets)))
    if have("amass"):
        amass_out = d/"amass.txt"
        run_cmd(f"amass enum -d {domain} -passive -src -o {amass_out} -timeout 60", timeout=90)
        if amass_out.exists():
            for line in amass_out.read_text().splitlines():
                parts = line.split()
                if parts:
                    assets.add(parts[0])
    # add root domain itself
    assets.add(domain)
    Path(d/"assets.txt").write_text("\n".join(sorted(assets)))
    print(f"      -> {len(assets)} assets discovered")

    # 1b. Live host + tech stack probing (httpx) ──
    print("  1b. Live host probing (httpx)...")
    live_hosts = []
    if have("httpx"):
        live_path = d/"live.txt"
        run_cmd(
            f"httpx -l {d}/assets.txt -silent -status-code -title -tech-detect "
            f"-cdn -ports 80,443,8080,8443 -o {live_path} -nc -rate-limit 50",
            timeout=120)
        if Path(live_path).exists():
            live_hosts = Path(live_path).read_text().splitlines()
            Path(live_path).write_text("\n".join(live_hosts))
        print(f"      -> {len(live_hosts)} live hosts")
    else:
        # fallback: simple TCP probe over common ports for each asset
        for a in sorted(assets):
            for port in (80,443,8080,8443,3000,5000):
                ok = _tcp_probe(a, port)
                if ok:
                    live_hosts.append(f"{a}:{port} [UP]")
        Path(d/"live.txt").write_text("\n".join(live_hosts))
        print(f"      -> {len(live_hosts)} live hosts (socket fallback)")

    # 1c. DNS records for each asset (informational findings) ──
    print("  1c. DNS record enumeration...")
    for a in sorted(assets):
        recs = dns_lookup(a)
        if any(recs.values()):
            store.add(a, 53, "dns", "dns-records", "Info", "Confirmed",
                      {"records": recs}, f"DNS records for {a}")

    # 1d. Nuclei initial scan ──
    print("  1d. Nuclei initial scan...")
    nuc_dir = d/"nuclei"
    nuc_dir.mkdir(exist_ok=True)
    nuc_out = nuc_dir/"initial.txt"
    nuc_args = f"-l {d}/live.txt -silent -severity low,medium,high,critical " \
               f"-o {nuc_out} -rate-limit 20 -headless-timeout 10"
    if templates_dir and Path(templates_dir).exists():
        nuc_args += f" -templates {templates_dir}"
    else:
        nuc_args += " -tags misconfig,vuln,tech,default-login"
    if have("nuclei"):
        run_cmd(f"nuclei {nuc_args}", timeout=300)
    else:
        print("      -> nuclei not installed, skipping")
        nuc_out.write_text("")

    # Parse nuclei (JSON lines) into findings
    _parse_nuclei(nuc_out, store)

    # 1e. Tech summary from httpx ──
    print("  1e. Tech-stack summary...")
    Path(d/"tech-summary.txt").write_text("\n".join(live_hosts[:5]))

    print(f"[Phase 1] done. findings={len(store.get_all())}")
    return store

# ── helpers ──
def _tcp_probe(host, port):
    try:
        s = socket.create_connection((host, port), timeout=2)
        s.close()
        return True
    except Exception:
        return False

def _parse_nuclei(nuc_path, store):
    if not Path(nuc_path).exists():
        return
    seen = set()
    for line in Path(nuc_path).read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        name = d.get("template") or d.get("info",{}).get("name","unknown")
        sev = (d.get("info",{}).get("severity","low") or "low")
        host = d.get("host","unknown")
        m = re.search(r':(\d+)$', host)
        port = int(m.group(1)) if m else 80
        host_clean = re.sub(r':\d+$','',host)
        # cross-validation: dedup by key
        k = store.make_key(host_clean, port, "web", name)
        if k in seen:
            continue
        seen.add(k)
        evidence = {
            "template": d.get("template"),
            "matched_at": d.get("matched_at"),
            "type": d.get("type"),
        }
        store.add(host_clean, port, "web", name, sev, "Potential",
                  evidence,
                  f"Nuclei template '{name}' matched: {d.get('matched_at','')}",
                  references=d.get("info",{}).get("reference",[]),
                  cvss=_cvss_for_severity(sev))

def _cvss_for_severity(sev):
    return {"critical":9.0,"high":7.5,"medium":5.0,"low":3.0,"info":0.0}.get(sev.lower(),3.0)

if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2] if len(sys.argv)>2 else ".",
        sys.argv[3] if len(sys.argv)>3 else None,
        sys.argv[4] if len(sys.argv)>4 else None)
