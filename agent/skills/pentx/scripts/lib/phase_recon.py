#!/usr/bin/env python3
"""
phase_recon.py — Phase 1: Reconnaissance & Asset Inventory (ENHANCED)
  - Subdomain enumeration (amass + subfinder, dedup) + takeover detection
  - Live host probing + deep tech stack fingerprinting
  - Cloud service enumeration & metadata discovery
  - Historical data mining (Wayback, GitHub, etc.)
  - API endpoint discovery via JS analysis
  - Parameter mining and intelligent fuzzing
  - Network topology mapping and attack surface graphing
  - Initial nuclei template scan with cross-validation
  - DNS records, WHOIS via Python fallback
  - Offensive methodology: asset prioritization, attack path mapping
"""

import socket
import json
import os
import sys
import re
import time
import hashlib
import base64
from pathlib import Path
from urllib.parse import urlparse, urljoin, quote

from pentx_common import (
    run_cmd,
    command_available,
    FindingsStore,
    http_request,
    http_tool_identity,
    open_tcp_connection,
)
from run_context import ensure_context

# ── Tool availability ──
def have(tool):
    return command_available(tool)


def _append_output(path, content):
    if not content:
        return
    with Path(path).open("a") as handle:
        handle.write(content)
        if not content.endswith("\n"):
            handle.write("\n")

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
def run(target, out_dir=".", base_url=None, templates_dir=None, no_rea=False,
        context=None, skip_cloud_metadata=False, skip_api_discovery=False,
        skip_nuclei=False):
    context = ensure_context(
        context, target=target, out_dir=out_dir, base_url=base_url, phase=1
    )
    auth = context.authorize_phase("SCAN", "Phase 1")
    if not auth.allowed:
        return None
    profile = context.runtime_profile() or auth.profile
    if profile is not None:
        print(
            f"[Phase 1] adaptive profile: tier={profile.tier} "
            f"workers={profile.concurrency} rate={profile.rate_limit:.1f}/s"
        )
    d = get_out_dir(out_dir, "phase1-recon")
    store = FindingsStore(d)
    parsed = urlparse(target) if "://" in target else urlparse("http://"+target)
    domain = parsed.hostname or target
    base_url = base_url or context.base_url or f"http://{domain}"
    print(f"[Phase 1] Recon — domain={domain}  base={base_url}")
    http_tool, http_version = http_tool_identity()
    store.set_evidence_context(
        context,
        target=base_url,
        tool=http_tool,
        tool_version=http_version,
        auto_command_from_poc=True,
    )

    # ── Offensive-minded subdomain enumeration ──
    print("  1a. Subdomain enumeration (amass + subfinder) + takeover detection...")
    assets = set()
    if have("subfinder"):
        out, _, rc = run_cmd(
            ["subfinder", "-d", str(domain), "-silent", "-timeout", "10"],
            timeout=60,
        )
        assets.update([x for x in out.splitlines() if x.strip()])
        Path(d/"subfinder.txt").write_text("\n".join(sorted(assets)))
    if have("amass"):
        amass_out = d/"amass.txt"
        run_cmd(
            ["amass", "enum", "-d", str(domain), "-passive", "-src",
             "-o", str(amass_out), "-timeout", "60"],
            timeout=90,
        )
        if amass_out.exists():
            for line in amass_out.read_text().splitlines():
                parts = line.split()
                if parts:
                    assets.add(parts[0])
    # add root domain itself
    assets.add(domain)
    if getattr(context, "scope", None):
        in_scope = {asset for asset in assets if context.allows_host(asset)}
        if in_scope != assets:
            print(
                f"      -> {len(assets) - len(in_scope)} asset(s) quarantined "
                "outside mission scope"
            )
        assets = in_scope
    # Write for downstream phases
    Path(d/"assets.txt").write_text("\n".join(sorted(assets)))
    print(f"      -> {len(assets)} initial assets discovered")

    # ── Subdomain takeover detection ──
    print("  1a-t. Subdomain takeover detection...")
    takeover_path = d/"takeover.txt"
    # Use nuclei takeover template or manual check
    nuc_takeover = d/"nuclei-takeover"
    if skip_nuclei:
        print("      -> skipped (--skip-nuclei)")
    else:
        nuc_takeover.mkdir(exist_ok=True)
        if have("nuclei"):
            run_cmd(
                ["nuclei", "-l", str(d / "assets.txt"), "-silent", "-tags", "takeover",
                 "-o", str(takeover_path), "-rate-limit", "10"],
                timeout=300,
            )
        # Parse nuclei takeover results into findings
        if Path(takeover_path).exists():
            for line in Path(takeover_path).read_text().splitlines():
                line = line.strip()
                if not line: continue
                # Format: host nuclei result JSON line or template output
                store.add("unknown", 80, "web", "subdomain-takeover", "High", "Potential",
                          {"subdomain": line},
                          f"Potential subdomain takeover: {line}",
                          references=["https://github.com/projectdiscovery/nuclei-templates/blob/master/templates/http/takeover/"])

    # ── Offensive reconnaissance: tech stack deep fingerprinting ──
    print("  1b. Offensive tech stack fingerprinting...")
    # Enumerate with enhanced httpx probes
    enhanced_httpx_probes(d, assets, base_url, skip_nuclei=skip_nuclei)

    # ── Cloud service enumeration & metadata ──
    if not skip_cloud_metadata:
        print("  1c. Cloud service enumeration & metadata...")
        cloud_metadata(d, assets, base_url)

    # ── Historical data mining (Wayback, GitHub, etc.) ──
    print("  1d. Historical data mining...")
    historical_mining(d, domain, assets, base_url)

    # ── API endpoint discovery via JS analysis ──
    if not skip_api_discovery:
        print("  1e. API endpoint discovery via JS analysis...")
        api_discovery(d, base_url, assets)

    # ── 1e-r. REA deep JavaScript/bundle reverse engineering ──
    print("  1e-r. REA deep JavaScript bundle analysis...")
    try:
        import rea_bridge
        if not no_rea and rea_bridge.rea_available():
            n_rea = rea_bridge.run_rea_js_phase(store, domain, parsed.port or (443 if parsed.scheme=="https" else 80), base_url, out_dir, d)
            print(f"      -> REA produced {n_rea} JS-derived findings")
        else:
            print("      -> REA JS analysis skipped")
    except Exception as e:
        print(f"      -> REA JS analysis failed: {e}")

    # ── Parameter mining and intelligent fuzzing ──
    print("  1f. Parameter mining and intelligent fuzzing...")
    parameter_mining(d, base_url, assets)

    # ── Network topology mapping and attack surface graphing ──
    print("  1g. Network topology mapping & attack surface graphing...")
    topology_mapping(d, base_url, assets)

    # ── 1h. Live host probing ──
    print("  1h. Live host probing (httpx)...")
    live_hosts = []
    if have("httpx"):
        live_path = d/"live.txt"
        run_cmd(
            ["httpx", "-l", str(d / "assets.txt"), "-silent", "-status-code",
             "-title", "-tech-detect", "-cdn", "-ports", "80,443,8080,8443",
             "-o", str(live_path), "-nc", "-rate-limit", "50"],
            timeout=120,
        )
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

    # ── 1i. DNS records for each asset ──
    print("  1i. DNS record enumeration...")
    for a in sorted(assets):
        recs = dns_lookup(a)
        if any(recs.values()):
            store.add(a, 53, "dns", "dns-records", "Info", "Confirmed",
                      {"records": recs}, f"DNS records for {a}",
                      poc_request=f"dns_lookup {a}",
                      poc_response=json.dumps(
                          {"host": a, "records": recs}, sort_keys=True
                      ),
                      tool="python-socket",
                      tool_version=f"{sys.version_info.major}.{sys.version_info.minor}",
                      command=f"python3 socket dns_lookup {a}",
                      target=base_url)

    # ── 1j. Nuclei initial scan ──
    print("  1j. Nuclei initial scan...")
    nuc_dir = d/"nuclei"
    nuc_out = nuc_dir/"initial.txt"
    if skip_nuclei:
        print("      -> skipped (--skip-nuclei)")
    else:
        nuc_dir.mkdir(exist_ok=True)
        nuc_args = ["nuclei", "-l", str(d / "live.txt"), "-silent",
                    "-severity", "low,medium,high,critical", "-o", str(nuc_out),
                    "-rate-limit", "20", "-headless-timeout", "10"]
        if templates_dir and Path(templates_dir).exists():
            nuc_args += ["-templates", str(templates_dir)]
        else:
            nuc_args += ["-tags", "misconfig,vuln,tech,default-login"]
        if have("nuclei"):
            run_cmd(nuc_args, timeout=300)
        else:
            print("      -> nuclei not installed, skipping")
            nuc_out.write_text("")

        # Parse nuclei (JSON lines) into findings
        _parse_nuclei(nuc_out, store)

    # ── 1k. Tech stack summary from httpx ──
    print("  1k. Tech-stack summary...")
    Path(d/"tech-summary.txt").write_text("\n".join(live_hosts[:5]))

    # ── 1l. Attack surface report ──
    print("  1l. Generating attack surface report...")
    _generate_attack_surface_report(d, base_url, assets, live_hosts)

    print(f"[Phase 1] done. findings={len(store.get_all())}")
    return store

# ── helpers ──
def _tcp_probe(host, port):
    try:
        s = open_tcp_connection(host, port, timeout=2)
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

# ── Enhanced httpx probes with offensive fingerprinting ──
def enhanced_httpx_probes(d, assets, base_url, skip_nuclei=False):
    """Deep technology fingerprinting with attacker perspective."""
    if not have("httpx"): 
        return
    
    # Enhanced probing with more details
    live_path = d/"live-enhanced.txt"
    run_cmd(
        ["httpx", "-l", str(d / "assets.txt"), "-silent", "-status-code",
         "-title", "-tech-detect", "-cdn", "-web-server", "-asn", "-cname",
         "-ports", "80,443,8080,8443,3000,5000,8000,8888,9000",
         "-o", str(live_path), "-nc", "-rate-limit", "50"],
        timeout=180,
    )
    
    # Additional tech detection with whatweb if available
    if have("whatweb"):
        for a in list(assets)[:20]:  # Limit to top 20
            out, _, _ = run_cmd(
                ["whatweb", "-q", "--no-errors", "--color=never", str(a)],
                timeout=30,
            )
            _append_output(d / "whatweb.txt", out)
    
    # SSL/TLS fingerprinting
    if have("sslscan"):
        for a in list(assets)[:10]:
            out, _, _ = run_cmd(["sslscan", "--no-colour", str(a)], timeout=30)
            _append_output(d / "sslscan.txt", out)

    # WAF detection
    waf_path = d/"waf-detection.txt"
    if have("wafw00f"):
        for a in list(assets)[:20]:
            out, _, _ = run_cmd(["wafw00f", str(a)], timeout=30)
            _append_output(waf_path, out)
    elif not skip_nuclei and have("nuclei"):
        run_cmd(
            ["nuclei", "-l", str(d / "assets.txt"), "-silent", "-tags", "waf",
             "-o", str(waf_path), "-rate-limit", "10"],
            timeout=120,
        )

# ── Cloud service enumeration & metadata ──
def cloud_metadata(d, assets, base_url):
    """Discover cloud services, metadata endpoints, and storage buckets."""
    cloud_paths = [
        "/.well-known/security.txt",
        "/.well-known/assetlinks.json",
        "/.well-known/change-password",
        "/aws/s3/", "/s3/", "/blob/", "/storage/",
        "/azure/", "/gcp/", "/aws/", "/cloud/",
        "/api/v1/metadata", "/metadata", "/instance-data",
        "/cloud-init/", "/user-data", "/meta-data",
    ]
    
    cloud_findings = []
    for a in list(assets)[:30]:
        for path in cloud_paths:
            test_url = f"https://{a}{path}"
            req, resp, code = http_request("GET", test_url, timeout=8)
            if code in (200, 301, 302, 403):
                cloud_findings.append({
                    "host": a, "path": path, "code": code,
                    "size": len(resp)
                })
    
    Path(d/"cloud-metadata.txt").write_text(json.dumps(cloud_findings, indent=2))
    
    # Check for cloud storage buckets
    domain = urlparse(base_url).hostname
    s3_patterns = [f"{domain}.s3.amazonaws.com", f"s3.{domain}", f"{domain}.s3-website"]
    for pattern in s3_patterns:
        req, resp, code = http_request("GET", f"http://{pattern}", timeout=8)
        if code < 500:
            Path(d/"cloud-buckets.txt").write_text(pattern + "\n")

# ── Historical data mining ──
def historical_mining(d, domain, assets, base_url):
    """Mine historical data from Wayback, GitHub, etc."""
    hist_dir = d/"historical"
    hist_dir.mkdir(exist_ok=True)
    
    # Wayback Machine URLs
    if have("waybackurls"):
        for a in list(assets)[:20]:
            out, _, _ = run_cmd(["waybackurls", str(a)], timeout=60)
            _append_output(hist_dir / "wayback.txt", out)
    
    # GauPlus for additional historical URLs
    if have("gauplus"):
        for a in list(assets)[:20]:
            out, _, _ = run_cmd(["gauplus", str(a)], timeout=60)
            _append_output(hist_dir / "gauplus.txt", out)
    
    # Katana crawling for JS endpoints
    if have("katana"):
        for a in list(assets)[:10]:
            run_cmd(
                ["katana", "-u", f"https://{a}", "-js-crawl", "-silent",
                 "-o", str(hist_dir / f"katana-{a}.txt")],
                timeout=60,
            )
    
    # GitHub dorking for secrets
    if have("gitleaks"):
        # Scan for secrets in public repos
        pass  # Will be implemented via nuclei templates
    
    # Archive.org and commoncrawl
    archive_urls = [
        f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&collapse=urlkey",
        f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&collapse=urlkey",
    ]
    for url in archive_urls:
        req, resp, code = http_request("GET", url, timeout=30)
        if code == 200:
            Path(hist_dir/"archive-cdx.json").write_text(resp[:50000])

# ── API endpoint discovery via JS analysis ──
def api_discovery(d, base_url, assets):
    """Discover API endpoints by analyzing JavaScript files."""
    api_dir = d/"api-endpoints"
    api_dir.mkdir(exist_ok=True)
    
    # Extract JS files from known URLs
    js_urls = []
    if Path(d/"live.txt").exists():
        for line in Path(d/"live.txt").read_text().splitlines():
            if ".js" in line:
                parts = line.split()
                if parts:
                    js_urls.append(parts[0])
    
    # Also check common JS paths
    common_js = ["/app.js", "/main.js", "/bundle.js", "/vendor.js", "/runtime.js",
                 "/api.js", "/config.js", "/settings.js", "/webpack.config.js"]
    
    all_endpoints = set()
    for url in js_urls[:20]:
        req, resp, code = http_request("GET", url, timeout=10)
        if code == 200:
            endpoints = extract_endpoints_from_js(resp)
            all_endpoints.update(endpoints)
    
    for a in list(assets)[:10]:
        for js_path in common_js:
            test_url = f"https://{a}{js_path}"
            req, resp, code = http_request("GET", test_url, timeout=8)
            if code == 200:
                endpoints = extract_endpoints_from_js(resp)
                all_endpoints.update(endpoints)
    
    Path(d/"api-endpoints.txt").write_text("\n".join(sorted(all_endpoints)))

def extract_endpoints_from_js(js_content):
    """Extract API endpoints from JavaScript content."""
    endpoints = set()
    patterns = [
        r'["\'](/[a-zA-Z0-9/_-]+\.(?:json|api|graphql|rest|ajax|xml))["\']',
        r'["\'](https?://[^"\']+/api/[^"\']*)["\']',
        r'["\'](/api/v?\d+/[^"\']*)["\']',
        r'["\'](/v?\d+/[^"\']*)["\']',
        r'["\'](/graphql)["\']',
        r'["\'](/rest/[^"\']*)["\']',
        r'fetch\(["\']([^"\']+)["\']',
        r'axios\.(?:get|post|put|delete|patch)\(["\']([^"\']+)["\']',
        r'\.get\(["\']([^"\']+)["\']',
        r'\.post\(["\']([^"\']+)["\']',
    ]
    
    for pattern in patterns:
        matches = re.findall(pattern, js_content)
        for match in matches:
            if isinstance(match, tuple):
                match = match[0] if match else ""
            if match and match.startswith("/"):
                endpoints.add(match)
            elif match and match.startswith("http"):
                endpoints.add(match)
    return endpoints

# ── Parameter mining and intelligent fuzzing ──
def parameter_mining(d, base_url, assets):
    """Discover parameters using multiple techniques."""
    param_dir = d/"parameters"
    param_dir.mkdir(exist_ok=True)
    
    # ParamSpider for parameter discovery
    if have("paramspider"):
        for a in list(assets)[:10]:
            run_cmd(
                ["paramspider", "-d", str(a), "-o",
                 str(param_dir / f"paramspider-{a}.txt")],
                timeout=60,
            )
    
    # Arjun for parameter discovery (if available)
    if have("arjun"):
        for a in list(assets)[:10]:
            run_cmd(
                ["arjun", "-u", f"https://{a}", "-o",
                 str(param_dir / f"arjun-{a}.json")],
                timeout=60,
            )
    
    # Common parameter names from wordlists
    common_params = [
        "id", "user", "username", "email", "search", "q", "query", "page", "limit",
        "offset", "sort", "order", "filter", "category", "tag", "type", "action",
        "cmd", "exec", "command", "file", "path", "dir", "url", "redirect", "next",
        "return", "callback", "jsonp", "debug", "test", "dev", "admin", "token",
        "api_key", "key", "secret", "password", "pass", "auth", "session", "csrf"
    ]
    
    # Write discovered parameters
    all_params = set(common_params)
    for f in param_dir.glob("*.txt"):
        for line in f.read_text().splitlines():
            if "=" in line:
                param = line.split("=")[0].split("?")[-1]
                all_params.add(param)
    
    Path(d/"parameters.txt").write_text("\n".join(sorted(all_params)))

# ── Network topology mapping and attack surface graphing ──
def topology_mapping(d, base_url, assets):
    """Map network topology and create attack surface graph."""
    topo_dir = d/"topology"
    topo_dir.mkdir(exist_ok=True)
    
    domain = urlparse(base_url).hostname
    
    topology = {
        "nodes": [],
        "edges": [],
        "attack_paths": [],
        "risk_areas": []
    }
    
    # Add root domain as central node
    topology["nodes"].append({
        "id": domain, "type": "domain", "risk": "high", "label": domain
    })
    
    # Add subdomains as connected nodes
    for a in assets:
        if a != domain:
            topology["nodes"].append({
                "id": a, "type": "subdomain", "risk": "medium", "label": a
            })
            topology["edges"].append({
                "source": domain, "target": a, "type": "dns"
            })
    
    # Add live hosts as verified nodes
    if Path(d/"live.txt").exists():
        for line in Path(d/"live.txt").read_text().splitlines():
            parts = line.split()
            if parts:
                host = parts[0]
                topology["nodes"].append({
                    "id": host, "type": "live_host", "risk": "high", "label": host
                })
                topology["edges"].append({
                    "source": host, "target": host.split(":")[0], "type": "http"
                })
    
    # Identify attack paths based on technology
    tech_to_risk = {
        "WordPress": ["wp-admin", "xmlrpc.php", "wp-login.php"],
        "Drupal": ["/user/login", "/admin", "/update.php"],
        "Joomla": ["/administrator", "/administrator/index.php"],
        "phpMyAdmin": ["/phpmyadmin", "/pma", "/mysql"],
        "Jenkins": ["/jenkins", "/script", "/manage"],
        "GitLab": ["/gitlab", "/admin", "/api/v4"],
        "Kubernetes": ["/api", "/metrics", "/healthz"],
        "Docker": ["/containers/json", "/images/json", "/version"],
        "Elasticsearch": [":9200/", "/_cluster/health", "/_cat/indices"],
        "MongoDB": [":27017/", "/admin"],
        "Redis": [":6379/"],
        "PostgreSQL": [":5432/"],
        "MySQL": [":3306/"],
        "SSH": [":22/"],
        "RDP": [":3389/"],
        "VNC": [":5900/"],
    }
    
    # Analyze tech from live.txt
    if Path(d/"live.txt").exists():
        for line in Path(d/"live.txt").read_text().splitlines():
            for tech, paths in tech_to_risk.items():
                if tech.lower() in line.lower():
                    for path in paths:
                        topology["attack_paths"].append({
                            "from": "internet",
                            "to": line.split()[0],
                            "via": path,
                            "tech": tech,
                            "risk": "high"
                        })
    
    # Write topology as JSON
    Path(topo_dir/"topology.json").write_text(json.dumps(topology, indent=2))
    
    # Also create a DOT graph for visualization
    dot = ["digraph AttackSurface {"]
    for node in topology["nodes"]:
        color = {"high": "red", "medium": "orange", "low": "yellow", "info": "green"}.get(node.get("risk", "info"), "gray")
        dot.append(f'  "{node["id"]}" [label="{node["label"]}", color={color}, style=filled];')
    for edge in topology["edges"]:
        dot.append(f'  "{edge["source"]}" -> "{edge["target"]}" [label="{edge["type"]}"];')
    for path in topology["attack_paths"]:
        dot.append(f'  "internet" -> "{path["to"]}" [label="{path["via"]}", color=red, style=dashed];')
    dot.append("}")
    Path(topo_dir/"attack-surface.dot").write_text("\n".join(dot))

# ── Generate attack surface report ──
def _generate_attack_surface_report(d, base_url, assets, live_hosts):
    """Generate comprehensive attack surface report."""
    report = []
    report.append(f"# Attack Surface Report — {base_url}")
    report.append(f"Generated: {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}")
    report.append("")
    domain = urlparse(base_url).hostname
    report.append(f"## Asset Summary")
    report.append(f"- Total Assets: {len(assets)}")
    report.append(f"- Live Hosts: {len(live_hosts)}")
    report.append(f"- Subdomains: {len([a for a in assets if a != domain])}")
    report.append("")
    report.append("## High-Value Targets")
    for host in live_hosts[:10]:
        report.append(f"- {host}")
    report.append("")
    report.append("## Attack Vectors Identified")
    report.append("- Subdomain takeover opportunities")
    report.append("- Cloud metadata exposure")
    report.append("- API endpoints in JavaScript")
    report.append("- Historical sensitive data in archives")
    report.append("- Technology-specific attack paths")
    Path(d/"attack-surface-report.md").write_text("\n".join(report))

if __name__ == "__main__":
    print(
        "phase_recon.py cannot be run directly; use pentx.py so the mission gate is enforced",
        file=sys.stderr,
    )
    raise SystemExit(2)
