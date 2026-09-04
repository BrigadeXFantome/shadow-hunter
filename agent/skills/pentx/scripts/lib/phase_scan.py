#!/usr/bin/env python3
"""
phase_scan.py — Phase 2: Deep Scanning & Enumeration
  - Nmap Vuln scripts + service/version detection (+ NSE into findings)
  - Web directory/file fuzzing (ffuf, fallback: pentx_common.dir_brute)
  - Web server hardening checks (nikto)
  - SSL/TLS probe via pentx_common
  - Cross-validate: correlate nmap services with live httpx data
"""

import json
import os
import sys
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from pentx_common import run_cmd, FindingsStore, http_request, port_scan, dir_brute

def have(tool):
    out, _, _ = run_cmd(f"command -v {tool}")
    return bool(out.strip())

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
    if have("nmap"):
        # -O (OS detect) requires root; run without it for non-root
        _, stderr, rc = run_cmd(
            f"nmap -sV -p {port_range} "
            f"--script=vuln,auth,exploit,discovery,default "
            f"-oX {xml_out} -oG {gnmp_out} {host} -T4 --open",
            timeout=300)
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
    count = 0
    for host_el in root.findall(".//host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr","unknown")
        for port_el in host_el.findall(".//port"):
            pid = port_el.find("portid")
            port = int(pid.text) if pid is not None else 0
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
                          poc_response=output)
                count += 1
            # informational port
            store.add(ip, port, "service", "open-port",
                      "Info", "Confirmed",
                      {"service": svc_name, "version": f"{svc_ver} {svc_extra}".strip(), "protocol": proto},
                      f"{proto}/{port} open — {svc_name} {svc_ver}".strip())
    print(f"      -> {count} nmap script findings parsed")

# ── ffuf / dir brute ──
def ffuf_scan(base_url, d, store):
    print(f"  2b. Web content fuzzing (ffuf / fallback)...")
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
            f"ffuf -u {base_url}/FUZZ -w {wl} "
            f"-mc 200,204,301,302,307,401,403,405,500 "
            f"-t 50 -o {results_path} -of json "
            f"-H 'User-Agent: Pentx/1.0'",
            timeout=180,
            cwd=ffuf_dir)
    else:
        # Python fallback
        found = dir_brute(base_url, threads=30, timeout=8)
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
def nikto_scan(base_url, d):
    print(f"  2c. Nikto web server scan...")
    nikto_out = d/"nikto.txt"
    if not have("nikto"):
        nikto_out.write_text("[!] nikto not installed\n")
        return
    run_cmd(f"nikto -h {base_url} -Tuning 1234567890abcde -output {nikto_out}",
            timeout=240)
    _parse_nikto(nikto_out, base_url)

def _parse_nikto(path, base_url):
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
        key = store.make_key(host, 80, "web", f"nikto:{ref or desc[:40]}")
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
def run(target, out_dir=".", base_url=None, phase1_live=None):
    d = _get_out(Path(out_dir)/"phase2-scan")
    store = FindingsStore(d)
    parsed = urlparse(target) if "://" in target else urlparse("http://"+target)
    host = parsed.hostname or target
    base_url = base_url or (f"https://{host}" if str(target).startswith("https") else f"http://{host}")
    print(f"[Phase 2] Scan — host={host}")

    port_range = "80,443,8080,8443,3000,5000,22,21,23,110,995,143,993,587,465,3389,5900,6379,27017,1433,3306,5432"
    xml_path = nmap_scan(host, port_range, d)
    parse_nmap(xml_path, store)

    ffuf_scan(base_url, d, store)
    nikto_scan(base_url, d)

    # correlate with phase1 httpx data if available
    if phase1_live and Path(phase1_live).exists():
        correlate_services(store, phase1_live, host)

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

if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2] if len(sys.argv)>2 else ".",
        sys.argv[3] if len(sys.argv)>3 else None,
        sys.argv[4] if len(sys.argv)>4 else None)
