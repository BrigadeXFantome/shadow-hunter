#!/usr/bin/env python3
"""
owscan_wrapper.py — OWScan integration for pentx Phase 3 (Vuln Assessment)
  - Wraps owscan.php for web vulnerability scanning
  - Parses output into pentx findings format
  - Supplements nuclei/sqlmap with owscan's detection capabilities
"""

import sys
import json
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from execution_backend import run_command

# ── OWScan paths ──
OWSCAN_DIR = Path(__file__).resolve().parent.parent.parent / "tools" / "owscan"
OWSCAN_PHP = OWSCAN_DIR / "owscan.php"
OWSCAN_EXE = OWSCAN_DIR / "owscan.exe"

# ── Check if owscan is available ──
def owscan_available() -> bool:
    """Check if owscan is usable (PHP binary or exe)."""
    # Check for PHP + owscan.php
    if OWSCAN_PHP.exists() and _which("php"):
        return True
    # Check for exe (Linux/Windows)
    if OWSCAN_EXE.exists() and OWSCAN_EXE.stat().st_mode & 0o111:
        return True
    return False

def _which(tool):
    return shutil.which(str(tool)) is not None

def run_owscan(target: str, output_dir: Optional[str] = None, timeout: int = 300) -> dict:
    """
    Run owscan against target.
    Returns dict with findings parsed from owscan output.
    
    target: URL like https://example.com:4280/
    output_dir: directory for owscan output files
    timeout: max seconds to wait for scan
    """
    if not owscan_available():
        return {"error": "owscan not available", "findings": []}
    
    out_dir = Path(output_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)
    log_file = out_dir / "owscan_log.txt"
    
    # Build command
    if OWSCAN_PHP.exists():
        php = shutil.which("php")
        if not php:
            return {"error": "php not found", "findings": []}
        cmd = [php, str(OWSCAN_PHP), "-u", str(target),
               f"--output={out_dir / 'owscan_results'}"]
    elif OWSCAN_EXE.exists():
        cmd = [str(OWSCAN_EXE), "-u", str(target),
               f"--output={out_dir / 'owscan_results'}"]
    else:
        return {"error": "owscan binary not found", "findings": []}
    
    # Run with timeout
    try:
        result = run_command(
            cmd,
            timeout=timeout,
            cwd=str(OWSCAN_DIR),
            tool="owscan",
        )
    except Exception as e:
        return {"error": str(e), "findings": []}
    if result.timed_out:
        return {"error": "owscan timed out", "findings": []}
    if result.error and result.returncode != 0:
        return {"error": result.error, "findings": []}
    output = result.stdout + result.stderr
    log_file.write_text(output)
    
    # Parse findings
    findings = _parse_owscan_output(output, target)
    
    return {
        "output_file": str(log_file),
        "findings": findings,
        "raw_output": output[:5000]
    }

def _parse_owscan_output(output: str, target: str) -> list:
    """Parse owscan output into pentx-compatible findings format."""
    findings: List[Dict[str, Any]] = []
    host = urlparse(target).hostname or "unknown"
    
    # OWScan typically outputs in format:
    # [CATEGORY] FINDING_NAME: Description
    # Or JSON format if --json flag used
    
    lines = output.split("\n")
    current_category = "web"
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
        
        # Skip banner/header lines
        if any(skip in line.lower() for skip in ["owscan", "started", "scanning", "please wait"]):
            continue
        
        # Parse finding lines
        # Pattern: [severity] finding_name: description
        severity_match = re.search(r'\[(critical|high|medium|low|info|warning)\]', line, re.I)
        if severity_match:
            sev = severity_match.group(1).capitalize()
            if sev == "Warning":
                sev = "Medium"
            
            # Extract finding name and description
            name_match = re.search(r'\[.*?\]\s*(.+?):\s*(.*)', line)
            if name_match:
                name = name_match.group(1).strip()[:60]
                desc = name_match.group(2).strip()
                
                findings.append({
                    "key": f"{host}:80:owscan:{name}",
                    "host": host,
                    "port": 80,
                    "category": "owscan",
                    "name": name,
                    "severity": sev,
                    "status": "Potential",  # owscan findings need manual verification
                    "evidence": {"raw_line": line},
                    "description": desc,
                    "remediation": _suggest_remediation(name, desc),
                    "cvss": _cvss_for_severity(sev),
                    "references": [],
                    "poc_request": "",
                    "poc_response": ""
                })
        
        # Alternative format: line contains CVE references
        cve_match = re.search(r'(CVE-\d{4}-\d+)', line, re.I)
        if cve_match:
            cve_id = cve_match.group(1)
            if not any(cve_id in f.get("name", "") for f in findings):
                findings.append({
                    "key": f"{host}:80:owscan:{cve_id}",
                    "host": host,
                    "port": 80,
                    "category": "owscan",
                    "name": cve_id,
                    "severity": "High",
                    "status": "Potential",
                    "evidence": {"raw_line": line},
                    "description": f"Potential vulnerability {cve_id} detected",
                    "remediation": f"Apply security patch for {cve_id}",
                    "cvss": 7.5,
                    "references": [f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id}"],
                    "poc_request": "",
                    "poc_response": ""
                })
    
    return findings

def _suggest_remediation(name: str, desc: str) -> str:
    """Suggest remediation based on finding type."""
    name_lower = name.lower()
    
    if "sql" in name_lower or "injection" in name_lower:
        return "Use parameterized queries/prepared statements. Input validation."
    elif "xss" in name_lower or "cross-site" in name_lower:
        return "Context-aware output encoding. CSP headers. Input validation."
    elif "csrf" in name_lower:
        return "Implement CSRF tokens. Verify Origin/Referer headers."
    elif "header" in name_lower:
        return "Add security headers (HSTS, CSP, X-Frame-Options)."
    elif "directory" in name_lower or "listing" in name_lower:
        return "Disable directory listing. Add index files."
    elif "file" in name_lower and "inclusion" in name_lower:
        return "Restrict file paths. Validate/whitelist allowed files."
    elif "auth" in name_lower or "login" in name_lower:
        return "Implement proper authentication. Use MFA."
    elif "ssl" in name_lower or "tls" in name_lower:
        return "Enforce TLS 1.2+. Disable weak ciphers."
    else:
        return "Review finding and apply appropriate security controls."

def _cvss_for_severity(sev: str) -> float:
    """Return base CVSS for severity."""
    return {"Critical": 9.5, "High": 7.5, "Medium": 5.0, "Low": 3.0, "Info": 0.0}.get(sev, 3.0)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: owscan_wrapper.py <target_url> [output_dir]")
        print("  Example: owscan_wrapper.py https://example.com output/owscan")
        sys.exit(1)
    
    target = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else "output/owscan"
    
    print(f"Running owscan against {target}...")
    result = run_owscan(target, out)
    
    if "error" in result:
        print(f"Error: {result['error']}")
        sys.exit(1)
    
    print(f"\nOWScan completed. Found {len(result['findings'])} issues.")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['name']}: {f['description'][:80]}")
