#!/usr/bin/env python3
"""
phase_scan.py — Phase 2: Deep Scanning & Enumeration (ENHANCED)
  - Nmap Vuln scripts + service/version detection (+ NSE into findings)
  - Web directory/file fuzzing (ffuf, fallback: pentx_common.dir_brute)
  - Web server hardening checks (nikto)
  - SSL/TLS probe via pentx_common
  - Cross-validate: correlate nmap services with live httpx data
  - Service dependency mapping and attack chaining
  - Credential exposure scanning and secret discovery
  - Backup/config file discovery and source code leak detection
  - Internal network enumeration and pivot path discovery
  - Offensive methodology: privilege escalation paths, lateral movement
  - Attack surface graphing and exploit chain identification
"""

import json
import os
import sys
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse, quote

from pentx_common import (
    run_cmd,
    command_available,
    FindingsStore,
    http_request,
    http_tool_identity,
    port_scan,
    dir_brute,
    proxy_active,
)
from run_context import ensure_context

DEFAULT_PORT_RANGE = (
    "80,443,8080,8443,3000,5000,22,21,23,110,995,143,993,587,465,"
    "3389,5900,6379,27017,1433,3306,5432"
)

def have(tool):
    return command_available(tool)

def _get_out(d):
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    return d

# ── Nmap (Vuln/Service/OS) ──
def nmap_scan(host, port_range, d):
    print(f"  2a. Nmap deep scan ({host}, ports={port_range})...")
    xml_out = d/"nmap_vuln.xml"
    gnmp_out = d/"nmap_vuln.gnmap"
    console_out = d/"nmap_console.txt"
    rc = 1
    if have("nmap") and not proxy_active():
        # -O (OS detect) requires root; run without it for non-root
        _, stderr, rc = run_cmd(
            ["nmap", "-sV", "-p", str(port_range),
             "--script=vuln,auth,exploit,discovery,default",
             "-oX", str(xml_out), "-oG", str(gnmp_out),
             "-T4", "--open", "--", str(host)],
            timeout=300,
        )
        with console_out.open("w") as f:
            f.write(f"nmap stderr:\n{stderr}\n")
    else:
        console_out.write_text("[!] nmap not found; using socket fallback")
        # socket fallback
        ports = []
        for part in port_range.split(","):
            part = part.strip()
            if "-" in part:
                a,b = map(int, part.split("-"))
                ports.extend(range(a,b+1))
            else:
                if part.isdigit(): ports.append(int(part))
        open_ports = port_scan(host, ports[:200])
        # write a simplified XML-like record
        for p, banner in open_ports:
            console_out.write_text(f"  open {p}/tcp {banner}\n")
    return xml_out

def parse_nmap(xml_path, store):
    """Parse nmap XML output → findings via NSE scripts + service info."""
    if not Path(xml_path).exists():
        return
    try:
        tree = ET.parse(str(xml_path))
    except Exception as e:
        print(f"  [!] nmap parse error: {e}")
        return
    root = tree.getroot()
    nmap_version = str(root.get("version") or "unknown")
    count = 0
    for host_el in root.findall(".//host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr","unknown")
        for port_el in host_el.findall(".//port"):
            port = int(port_el.get("portid") or 0)
            proto = port_el.get("protocol","tcp")
            svc_el = port_el.find("service")
            svc_name  = (svc_el.get("name","")      if svc_el is not None else "")
            svc_ver   = (svc_el.get("product","")    if svc_el is not None else "")
            svc_extra = (svc_el.get("extrainfo","")  if svc_el is not None else "")
            # open?
            st = port_el.find("state")
            if st is None or st.get("state") != "open":
                continue
            # NSE scripts
            for script in port_el.findall(".//script"):
                sid    = script.get("id","")
                output = script.get("output","")[:3000]
                sev = _sev_from_nse(sid, output)
                cat  = "nse" if sid.startswith("vuln-") or "vuln" in sid else "nmap"
                key  = store.make_key(ip, port, cat, sid)
                store.add(ip, port, cat, sid, sev,
                          "Confirmed" if sev != "Info" else "Potential",
                          {"nmap_script": sid, "output": output, "service": svc_name, "version": f"{svc_ver} {svc_extra}".strip()},
                          f"Nmap NSE: {sid} on {proto}/{port} ({svc_name})",
                          poc_request=f"nmap script {sid} {ip}:{port}/{proto}",
                          poc_response=output,
                          tool="nmap",
                          tool_version=nmap_version,
                          command=f"nmap -sV -p {port} --script {sid} {ip}",
                          target=f"{ip}:{port}/{proto}")
                count += 1
            # informational port
            port_evidence = {
                "service": svc_name,
                "version": f"{svc_ver} {svc_extra}".strip(),
                "protocol": proto,
            }
            store.add(ip, port, "service", "open-port",
                      "Info", "Confirmed",
                      port_evidence,
                      f"{proto}/{port} open — {svc_name} {svc_ver}".strip(),
                      poc_request=f"nmap service probe {ip}:{port}/{proto}",
                      poc_response=json.dumps(port_evidence, sort_keys=True),
                      tool="nmap",
                      tool_version=nmap_version,
                      command=f"nmap -sV -p {port} {ip}",
                      target=f"{ip}:{port}/{proto}")
    print(f"      -> {count} nmap script findings parsed")

# ── ffuf / dir brute ──
def ffuf_scan(base_url, d, store, profile=None):
    print(f"  2b. Web content fuzzing (ffuf / fallback)...")
    threads = max(1, int(getattr(profile, "concurrency", 50) or 50))
    wait = max(0.0, 1.0 / max(0.1, float(getattr(profile, "rate_limit", 50.0) or 50.0)))
    request_timeout = max(3, int(getattr(profile, "timeout", 8) or 8))
    ffuf_dir = d/"ffuf"
    ffuf_dir.mkdir(exist_ok=True)
    results_path = ffuf_dir/"results.json"
    console_path = ffuf_dir/"console.txt"

    if have("ffuf"):
        wl = "/usr/share/wordlists/dirbuster/common.txt"
        if not Path(wl).exists():
            wl = "/data/data/com.termux/files/usr/share/wordlists/dirb/common.txt"
        if not Path(wl).exists():
            # write inline minimal wordlist
            wl = str(ffuf_dir/"wordlist.txt")
            Path(wl).write_text("\n".join([
                "admin","login","dashboard","api","test","config","backup",
                ".git",".env","robots.txt","sitemap.xml","wp-admin","phpmyadmin",
                "uploads","uploads/images","server-status","actuator","health",
                "swagger","api-docs","graphql","debug","dev","staging","panel",
                "settings","user","profile","console","shell","run","app.js",
                "package.json","composer.json","requirements.txt",".htaccess",
                "config.php.bak","web.config","crossdomain.xml","favicon.ico",
                "backup.zip","database","secret","internal","monitoring","pom.xml"
            ]))
        run_cmd(
            ["ffuf", "-u", f"{base_url}/FUZZ", "-w", str(wl),
             "-mc", "200,204,301,302,307,401,403,405,500",
             "-t", str(threads), "-rate", str(max(1, int(round(1.0 / wait)))),
             "-o", str(results_path), "-of", "json",
             "-H", "User-Agent: Pentx/1.0"],
            timeout=180,
            cwd=ffuf_dir,
        )
    else:
        # Python fallback
        found = dir_brute(
            base_url, threads=threads, timeout=request_timeout
        )
        Path(results_path).write_text(json.dumps({"results": [
            {"url":r["url"],"status":r["status"],"length":r["length"]} for r in found
        ]}, indent=2))

    parse_ffuf(results_path, base_url, store)  # parse ffuf JSON into findings
    print(f"      -> ffuf parse complete")

def parse_ffuf(ffuf_path, base_url, store):
    """Parse ffuf JSON output → findings."""
    if not Path(ffuf_path).exists():
        return
    try:
        data = json.loads(Path(ffuf_path).read_text())
    except Exception:
        # might be shell output, try parse lines
        return _parse_ffuf_text(ffuf_path, base_url, store)
    results = data.get("results", [])
    host = urlparse(base_url).hostname or "unknown"
    sensitive_paths = {".git",".env","config","backup","secret","internal",".htpasswd",
                       "web.config","database","debug","dump"}
    for r in results:
        url = r.get("url","")
        status = r.get("status",0)
        length = r.get("length",0)
        if status >= 400:
            continue
        is_sensitive = any(s in url.lower() for s in sensitive_paths)
        sev  = "Medium" if is_sensitive else ("Low" if status in (200,302) else "Info")
        name = "sensitive-exposure" if is_sensitive else "content-discovery"
        key  = store.make_key(host, 80, "web", f"{name}:{url}")
        store.add(host, 80, "web", name, sev, "Potential",
                  {"url": url, "status": status, "length": length},
                  f"Discovered: {url} (HTTP {status}, {length}B)")

def _parse_ffuf_text(path, base_url, store):
    host = urlparse(base_url).hostname or "unknown"
    for line in Path(path).read_text().splitlines():
        m = re.search(r'\[(\d+)\]\s+(\d+)B\s+(https?://\S+)', line)
        if not m: continue
        status = int(m.group(1))
        length = int(m.group(2))
        url    = m.group(3)
        sev    = "Medium" if ".env" in url or ".git" in url else "Low"
        name   = "sensitive-exposure" if sev=="Medium" else "content-discovery"
        store.add(host, 80, "web", name, sev, "Potential",
                  {"url": url, "status": status, "length": length},
                  f"Discovered: {url} (HTTP {status}, {length}B)")

# ── nikto ──
def nikto_scan(base_url, d, store):
    print(f"  2c. Nikto web server scan...")
    nikto_out = d/"nikto.txt"
    if not have("nikto"):
        nikto_out.write_text("[!] nikto not installed\n")
        return
    run_cmd(
        ["nikto", "-h", str(base_url), "-Tuning", "1234567890abcde",
         "-output", str(nikto_out)],
        timeout=240,
    )
    _parse_nikto(nikto_out, base_url, store)

def _parse_nikto(path, base_url, store):
    if not Path(path).exists(): return
    text = Path(path).read_text()
    host = urlparse(base_url).hostname or "unknown"
    pat = re.compile(r'\+\s+(OSVDB-\d+|CVE-\d+-\d+|[A-Z]+-\d+)?\s*[:/]\s*(.+)', re.I)
    for line in text.splitlines():
        m = pat.match(line)
        if not m: continue
        ref  = (m.group(1) or "").strip()
        desc = m.group(2).strip()
        if not desc: continue
        sev = "Medium"
        refs = [f"https://www.osvdb.org/show/{ref}"] if ref.startswith("OSVDB") else []
        refs += [f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={ref}"] if ref.startswith("CVE") else []
        # detect severity hints
        dl = desc.lower()
        if any(w in dl for w in ["sql injection","command execution","remote code","authentication bypass"]):
            sev = "High"
        elif any(w in dl for w in ["misconfiguration","directory listing","default password","outdated"]):
            sev = "Medium"
        store.add(host, 80, "web", f"nikto:{ref or 'finding'}", sev, "Potential",
                  {"osvdb": ref, "nikto_output": desc},
                  f"Nikto: {desc}",
                  references=refs)
    print(f"      -> nikto parse complete")

# ── Correlate nmap services with httpx live data ──
def correlate_services(store, phase1_live, host):
    """Cross-validate: confirm nmap-open ports that have HTTP in httpx, mark others."""
    if not Path(phase1_live).exists():
        return
    live = {}
    for line in Path(phase1_live).read_text().splitlines():
        # httpx format: url [status] [title] [tech]
        parts = line.split()
        if not parts: continue
        try:
            p_url = urlparse(parts[0])
            p = p_url.port or (443 if p_url.scheme=="https" else 80)
            live[p] = {"url": parts[0], "status": parts[1] if len(parts)>1 else "",
                        "title": parts[2] if len(parts)>2 else ""}
        except Exception:
            continue
    for f in store.get_all():
        if f["host"] != host: continue
        p = f["port"]
        if p in live:
            f["evidence"]["httpx_verified"] = live[p]
            f["status"] = "Confirmed"  # two sources agree = confirmed

# ── Main phase runner ──
def run(target, out_dir=".", base_url=None, phase1_live=None, context=None,
        skip_nmap=False):
    context = ensure_context(
        context, target=target, out_dir=out_dir, base_url=base_url, phase=2
    )
    auth = context.authorize_phase("SCAN", "Phase 2")
    if not auth.allowed:
        return None
    profile = context.runtime_profile() or auth.profile
    if profile is not None:
        print(
            f"[Phase 2] adaptive profile: tier={profile.tier} "
            f"workers={profile.concurrency} rate={profile.rate_limit:.1f}/s"
        )
    d = _get_out(Path(out_dir)/"phase2-scan")
    store = FindingsStore(d)
    parsed = urlparse(target) if "://" in target else urlparse("http://"+target)
    host = parsed.hostname or target
    base_url = base_url or context.base_url or (
        f"https://{host}" if str(target).startswith("https") else f"http://{host}"
    )
    print(f"[Phase 2] Scan — host={host}")
    http_tool, http_version = http_tool_identity()
    store.set_evidence_context(
        context,
        target=base_url,
        tool=http_tool,
        tool_version=http_version,
        auto_command_from_poc=True,
    )

    if not skip_nmap:
        xml_path = nmap_scan(host, DEFAULT_PORT_RANGE, d)
        parse_nmap(xml_path, store)

    ffuf_scan(base_url, d, store, profile=profile)
    nikto_scan(base_url, d, store)

    # ── Enhanced scanning with offensive methodology ──
    print("  2d. Service dependency mapping & attack chaining...")
    service_dependency_map(store, d, host, base_url)

    print("  2e. Credential exposure scanning & secret discovery...")
    credential_exposure_scan(store, d, host, base_url)

    print("  2f. Backup/config file discovery & source code leak detection...")
    backup_config_discovery(store, d, host, base_url)

    print("  2g. Internal network enumeration & pivot path discovery...")
    internal_network_enum(store, d, host, base_url)

    print("  2h. Attack surface graphing & exploit chain identification...")
    attack_surface_graph(store, d, host, base_url)

    # correlate with phase1 httpx data if available
    if phase1_live and Path(phase1_live).exists():
        correlate_services(store, phase1_live, host)

    # ── 2-rea. REA artifact inspection (binaries/APKs/DBs discovered) ──
    print("  2-rea. REA artifact inspection...")
    rea_artifacts = []
    art_file = Path(out_dir)/"rea-artifacts.txt"
    if art_file.exists():
        rea_artifacts += [l.strip() for l in art_file.read_text().splitlines() if l.strip()]
    for p in Path(out_dir).rglob("*"):
        if p.is_file() and p.suffix.lower() in {".apk",".sqlite",".db",".wasm",".exe",".dll",".so",".elf",".pyc",".zip",".ipa"}:
            rea_artifacts.append(str(p))
    try:
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import rea_bridge
        if rea_bridge.rea_available() and rea_artifacts:
            n = rea_bridge.run_rea_artifact_phase(store, host, 80, rea_artifacts, out_dir)
            print(f"      -> REA inspected {n} artifacts")
        else:
            print("      -> no artifacts or rea unavailable")
    except Exception as e:
        print(f"      -> REA artifact scan failed: {e}")

    print(f"[Phase 2] done. findings={len(store.get_all())}")
    return store

# ── helpers (moved up; referenced below) ──
def _sev_from_nse(sid, output):
    sid_l = sid.lower()
    out_u = output.upper()
    if any(w in sid_l for w in ["exploit"]): return "Critical"
    if "VULNERABLE" in out_u or any(w in sid_l for w in ["vuln","cve"]):
        return "High"
    if any(w in sid_l for w in ["auth","ssl","cert","info"]): return "Info"
    return "Medium"

# ── 2d: Service dependency mapping & attack chaining ──
def service_dependency_map(store, d, host, base_url):
    """Map service dependencies and identify attack chaining opportunities."""
    topology_dir = d/"topology"
    topology_dir.mkdir(exist_ok=True)
    
    topology = {
        "services": [],
        "dependencies": [],
        "attack_chains": []
    }
    
    # Collect all services from findings
    services = {}
    for f in store.get_all():
        if f["category"] == "service" or f["name"] == "open-port":
            port = f["port"]
            svc = f.get("evidence", {}).get("service", "")
            ver = f.get("evidence", {}).get("version", "")
            services[port] = {"service": svc, "version": ver, "host": f["host"]}
            topology["services"].append({
                "port": port,
                "service": svc,
                "version": ver,
                "risk": _service_risk(svc, ver)
            })
    
    # Identify attack chains based on service combinations
    attack_chains = _identify_attack_chains(services, host)
    topology["attack_chains"] = attack_chains
    
    Path(topology_dir/"dependency-map.json").write_text(json.dumps(topology, indent=2))
    print(f"      -> {len(attack_chains)} potential attack chains identified")

def _service_risk(svc, ver):
    """Assign risk level to service based on known vulnerabilities."""
    svc_lower = svc.lower() if svc else ""
    ver_lower = ver.lower() if ver else ""
    
    # Known high-risk services
    high_risk = {"ssh": "high", "mysql": "high", "redis": "critical",
                 "mongodb": "high", "postgresql": "medium",
                 "ms-sql": "high", "oracle": "high", "tomcat": "high",
                 "iis": "high", "apache": "medium", "nginx": "low"}
    
    for risk_svc, risk_level in high_risk.items():
        if risk_svc in svc_lower:
            # Check for outdated versions
            if any(old in ver_lower for old in ["2003", "2008", "2.2", "1.1", "7.0", "8.0", "6.x", "5.x"]):
                return "critical" if risk_level == "high" else risk_level
            return risk_level
    return "low"

def _identify_attack_chains(services, host):
    """Identify potential attack chains based on service combinations."""
    chains = []
    
    # Example: HTTP on port 80 + MySQL on 3306 -> possible DB access via SQLi
    has_http = any(p in (80, 443, 8080) for p in services)
    has_db = any(p in (3306, 5432, 6379, 27017, 1433) for p in services)
    has_admin = any(p in (22, 3389, 23) for p in services)
    
    if has_http and has_db:
        chains.append({
            "name": "Web-to-Database Lateral Movement",
            "description": "HTTP server with adjacent database service - exploitable via SQLi or SSRF",
            "entry_point": "HTTP endpoints",
            "pivot_path": "Database service",
            "risk": "critical",
            "ports": [p for p in services if p in (80, 443, 8080, 3306, 5432, 6379, 27017, 1433)]
        })
    
    if has_http and has_admin:
        chains.append({
            "name": "Privilege Escalation Path",
            "description": "Web-facing service with admin ports exposed",
            "entry_point": "HTTP endpoints",
            "pivot_path": "SSH/RDP/Admin services",
            "risk": "high",
            "ports": [p for p in services if p in (80, 443, 8080, 22, 3389)]
        })
    
    if 6379 in services and any(p in (80, 443) for p in services):
        chains.append({
            "name": "Redis-to-Web Pivot",
            "description": "Redis unauthenticated access can lead to web app compromise via config manipulation",
            "entry_point": "Redis (port 6379)",
            "pivot_path": "Web applications",
            "risk": "critical"
        })
    
    return chains

# ── 2e: Credential exposure scanning & secret discovery ──
def credential_exposure_scan(store, d, host, base_url):
    """Scan for exposed credentials, secrets, API keys, and sensitive data."""
    cred_dir = d/"credentials"
    cred_dir.mkdir(exist_ok=True)
    
    # Patterns for credential discovery
    secret_patterns = [
        (r'AKIA[0-9A-Z]{16}', 'AWS Access Key'),
        (r'ghp_[a-zA-Z0-9]{36}', 'GitHub Personal Access Token'),
        (r'gho_[a-zA-Z0-9]{36}', 'GitHub OAuth Token'),
        (r'ghu_[a-zA-Z0-9]{36}', 'GitHub User Token'),
        (r'ghs_[a-zA-Z0-9]{36}', 'GitHub Server Token'),
        (r'xox[baprs]-[a-zA-Z0-9-]+', 'Slack Token'),
        (r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----', 'Private Key'),
        (r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+', 'JWT Token'),
        (r'[0-9a-f]{32}', 'MD5 Hash'),
        (r'[0-9a-f]{40}', 'SHA1 Hash'),
        (r'(?:password|passwd|pwd|pass)\s*[=:]\s*["\']?([^"\'\s]+)', 'Password Disclosure'),
        (r'(?:api[_-]?key|apikey|auth)\s*[=:]\s*["\']?([^\s"\']+)', 'API Key'),
        (r'(?:secret|token)\s*[=:]\s*["\']?([^\s"\']+)', 'Secret/Token'),
        (r'BEGIN RSA PRIVATE KEY', 'RSA Private Key'),
        (r'database_url\s*[=:]\s*["\']([^"\']+)', 'Database URL'),
        (r'mysql://[^:]+:([^@]+)@', 'Database Credentials'),
    ]
    
    found_secrets = []
    
    # Scan live hosts and URLs
    urls_to_scan = []
    if Path(d/"../phase1-recon/live.txt").exists():
        for line in Path(d/"../phase1-recon/live.txt").read_text().splitlines():
            # live.txt lines are "<url> [status] [title] [tech]" — take first token
            first = line.split()[0] if line.split() else ""
            if first:
                urls_to_scan.append(first)

    # Also scan discovered paths from ffuf/nikto
    for f in store.get_all():
        if f.get("evidence", {}).get("url"):
            urls_to_scan.append(f["evidence"]["url"])

    unique_urls = list(set(urls_to_scan[:50]))  # Limit to avoid timeout

    for url in unique_urls:
        try:
            req, resp, code = http_request("GET", url, timeout=10)
        except Exception:
            continue
        for pattern, name in secret_patterns:
            matches = re.findall(pattern, resp, re.IGNORECASE)
            for match in matches:
                secret_value = match[0] if isinstance(match, tuple) else str(match)
                if len(secret_value) > 5:
                    secret_info = {
                        "url": url,
                        "type": name,
                        "value": "[REDACTED]",
                        "length": len(secret_value),
                        "code": code
                    }
                    found_secrets.append(secret_info)
                    store.add(host, 80, "secret", f"credential-{name.lower().replace(' ','-')}",
                              "High", "Potential", secret_info,
                              f"Potential credential/secret exposed at {url}",
                              "Rotate keys, remove secrets from public repos",
                              7.5 if "Private Key" in name else 6.5,
                              [], poc_request=req,
                              poc_response=f"[REDACTED potential {name} response; HTTP {code}]")
                    break  # One per URL
    
    Path(cred_dir/"secrets.json").write_text(json.dumps(found_secrets, indent=2))
    if found_secrets:
        print(f"      -> {len(found_secrets)} potential secrets discovered")

# ── 2f: Backup/config file discovery & source code leak detection ──
def backup_config_discovery(store, d, host, base_url):
    """Discover backup files, config files, and source code leaks."""
    bkp_dir = d/"backup-config"
    bkp_dir.mkdir(exist_ok=True)
    
    # Common backup and config paths
    backup_paths = [
        # Backup files
        "/backup.zip", "/backup.tar.gz", "/backup.sql", "/db.sql", "/database.sql",
        "/backup.bak", "/web.config.backup", "/.backup", "/backup_old.zip",
        
        # Config files
        "/config.php", "/config.json", "/config.yaml", "/config.yml",
        "/settings.php", "/settings.json", "/.env", "/.env.local", "/.env.backup",
        "/wp-config.php", "/wp-config.php.bak", "/configuration.php",
        
        # Source code
        "/app.js", "/main.js", "/bundle.js", "/vendor.js", "/runtime.js",
        "/app.py", "/main.py", "/__pycache__/", "/.git/", "/.svn/",
        
        # Sensitive endpoints
        "/.git/config", "/.git/HEAD", "/.env", "/.htpasswd",
        "/server-status", "/server-info", "/.aws/credentials",
        "/.ssh/id_rsa", "/id_rsa", "/.config/codeoss/credentials",
        
        # IDE/Editor files
        "/.vscode/settings.json", "/.idea/workspace.xml",
        
        # CI/CD
        "/.github/workflows/", "/.gitlab-ci.yml", "/.travis.yml",
        "/Jenkinsfile", "/deploy.sh",
    ]
    
    host_url = base_url
    port = urlparse(base_url).port or (443 if urlparse(base_url).scheme == "https" else 80)
    
    for path in backup_paths:
        test_url = f"{host_url.rstrip('/')}{path}"
        req, resp, code = http_request("GET", test_url, timeout=8)
        if code == 200 and len(resp) > 100:
            is_critical = any(k in path.lower() for k in [".git", ".env", "config", "backup", ".sql", "id_rsa", "credentials", "server-status"])
            sev = "Critical" if any(k in path.lower() for k in [".env", ".git", "id_rsa", "credentials", ".htaccess"]) else "High"
            store.add(host, port, "web", f"exposed-{path.split('.')[-1]}", 
                      sev, "Confirmed" if code == 200 else "Potential",
                      {"path": path, "status": code, "size": len(resp)},
                      f"Exposed {path} at {test_url}",
                      f"Remove {path}, restrict access, add to .gitignore",
                      9.8 if ".env" in path or ".git" in path else 7.5,
                      [] if not is_critical else ["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"],
                      poc_request=req, poc_response=resp[:3000])
            if is_critical:
                print(f"      -> [CRITICAL] Exposed: {path}")
    
    # Write backup discovery results
    Path(bkp_dir/"backup-config-found.txt").write_text(
        "\n".join([f for f in backup_paths if _path_exists(host_url, f)])
    )

def _path_exists(base_url, path):
    """Quick check if path exists on server."""
    url = f"{base_url.rstrip('/')}{path}"
    _, _, code = http_request("GET", url, timeout=5)
    return code == 200

# ── 2g: Internal network enumeration & pivot path discovery ──
def internal_network_enum(store, d, host, base_url):
    """Discover internal network topology, SSRF targets, and pivot paths."""
    net_dir = d/"internal-network"
    net_dir.mkdir(exist_ok=True)
    
    internal_targets = [
        "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
        "http://192.168.0.1/", "http://10.0.0.1/", "http://localhost/",
        "http://[::1]/", "file:///etc/passwd", "file:///etc/hostname",
        "http://metadata.google.internal/", "http://169.254.169.254/",
    ]
    
    # Use nmap scripts for internal network discovery if available
    if have("nmap"):
        run_cmd(
            ["nmap", "-sn", "-PE", "-PO", "--host-timeout", "60s",
             "-oN", str(net_dir / "host-discovery.txt"), "--", str(host)],
            timeout=60,
        )
    
    # Discover SSRF-capable endpoints
    ssrf_params = ["url", "image_url", "redirect", "next", "return", "callback",
                   "fetch", "proxy", "forward", "doc", "link", "source"]
    
    ssrf_vulnerabilities = []
    for param in ssrf_params[:5]:
        for internal_url in internal_targets[:3]:
            test_url = f"{base_url}?{param}={quote(internal_url)}"
            req, resp, code = http_request("GET", test_url, timeout=8)
            
            # Check for SSRF indicators
            ssrf_indicators = [
                "root:", "ami-id", "instance-id", "local-hostname",
                "127.0.0.1", "[::1]", "metadata.google",
                "meta-data", "network", "iam"
            ]
            
            if any(ind in resp for ind in ssrf_indicators):
                ssrf_vulnerabilities.append({
                    "param": param,
                    "internal_url": internal_url,
                    "response": resp[:500],
                    "status": code
                })
                store.add(host, 80, "web", "ssrf-internal",
                          "High", "Confirmed",
                          {"param": param, "internal_url": internal_url},
                          f"SSRF: Server fetches {internal_url} via param '{param}'",
                          "Validate input URLs; egress filtering; block internal IPs",
                          8.2,
                          ["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"],
                          poc_request=req, poc_response=resp[:2000])
                break
    
    Path(net_dir/"ssrf-findings.json").write_text(json.dumps(ssrf_vulnerabilities, indent=2))
    if ssrf_vulnerabilities:
        print(f"      -> {len(ssrf_vulnerabilities)} SSRF vectors to internal network")

# ── 2h: Attack surface graphing & exploit chain identification ──
def attack_surface_graph(store, d, host, base_url):
    """Build attack surface graph and identify exploit chains."""
    graph_dir = d/"attack-graph"
    graph_dir.mkdir(exist_ok=True)
    
    graph = {
        "target": host,
        "nodes": [],
        "edges": [],
        "exploit_chains": []
    }
    
    # Collect all findings and categorize them
    for f in store.get_all():
        node = {
            "id": f["key"],
            "label": f["name"],
            "category": f["category"],
            "severity": f["severity"],
            "status": f["status"],
            "port": f["port"],
            "host": f["host"]
        }
        graph["nodes"].append(node)
        
        # Create edges to other findings
        for other in store.get_all():
            if other["key"] != f["key"] and other["host"] == f["host"]:
                # Cross-reference related vulnerabilities
                if _related(f, other):
                    graph["edges"].append({
                        "source": f["key"],
                        "target": other["key"],
                        "relation": _relation_type(f, other)
                    })
    
    # Identify exploit chains
    chains = _build_exploit_chains(store)
    graph["exploit_chains"] = chains
    
    Path(graph_dir/"attack-surface.json").write_text(json.dumps(graph, indent=2))
    print(f"      -> {len(chains)} exploit chains identified")

def _related(f1, f2):
    """Check if two findings are related (attack chain potential)."""
    related_cats = [
        ("web", "web"),
        ("web", "service"),
        ("vuln", "misconfig"),
        ("secret", "web"),
    ]
    return (f1["category"], f2["category"]) in related_cats

def _relation_type(f1, f2):
    """Determine relation type between findings."""
    if f1["category"] == "web" and f2["category"] == "web":
        # If f1 is a vuln and f2 is exposed path -> exploitable
        if f1["severity"] in ("Critical", "High") and f2["status"] == "Confirmed":
            return "exploitable-via"
    return "related-to"

def _build_exploit_chains(store):
    """Build exploit chains from findings."""
    chains = []
    confirmed = store.get_confirmed()
    critical = [f for f in confirmed if f["severity"] in ("Critical", "High")]
    
    # Example: SQLi on web app + exposed database credentials = full DB compromise
    sqli_findings = [f for f in critical if "sqli" in f["name"].lower() or "sql" in f["name"].lower()]
    cred_findings = [f for f in critical if "credential" in f["name"].lower() or "secret" in f["name"].lower()]
    exposed_db = [f for f in critical if "database" in f["name"].lower() or "config" in f["name"].lower()]
    
    if sqli_findings and exposed_db:
        chains.append({
            "name": "Full Database Compromise",
            "steps": ["SQLi exploitation", "Credential extraction", "Database access"],
            "risk": "critical",
            "findings": [f["key"] for f in sqli_findings + exposed_db]
        })
    
    # Example: SSRF + exposed AWS metadata = cloud credential theft
    ssrf_findings = [f for f in critical if "ssrf" in f["name"].lower()]
    if ssrf_findings:
        chains.append({
            "name": "Cloud Credential Theft via SSRF",
            "steps": ["SSRF to cloud metadata", "Extract IAM credentials", "Cloud access"],
            "risk": "critical",
            "findings": [f["key"] for f in ssrf_findings]
        })
    
    return chains

if __name__ == "__main__":
    print(
        "phase_scan.py cannot be run directly; use pentx.py so the mission gate is enforced",
        file=sys.stderr,
    )
    raise SystemExit(2)
