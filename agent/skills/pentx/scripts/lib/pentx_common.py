#!/usr/bin/env python3
"""
pentx_common.py — Shared library for all pentx phases.
Provides: findings store (JSON), HTTP helpers, PoC capture, fallback scanners.
"""

import json
import os
import sys
import socket
import ssl
import time
import threading
import argparse
import subprocess
import shlex
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
    from bs4 import BeautifulSoup
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

# ──────────────────────────────────────────────────────────────────────
# Findings store (JSONL + in-memory dedup)
# ──────────────────────────────────────────────────────────────────────

class FindingsStore:
    def __init__(self, out_dir: Path):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.out_dir / "findings.jsonl"
        self._by_key: Dict[str, Dict] = {}
        self._load()

    def _load(self):
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                try:
                    f = json.loads(line)
                    self._by_key[f["key"]] = f
                except Exception:
                    pass

    def _save(self):
        with self.path.open("w") as f:
            for v in self._by_key.values():
                f.write(json.dumps(v) + "\n")

    @staticmethod
    def make_key(host: str, port: int, category: str, name: str) -> str:
        return f"{host}:{port}:{category}:{name}"

    def add(self, host: str, port: int, category: str, name: str,
            severity: str, status: str, evidence: Dict[str, Any],
            description: str = "", remediation: str = "", cvss: float = 0.0,
            references: List[str] = None, poc_request: str = "", poc_response: str = "") -> str:
        key = self.make_key(host, port, category, name)
        finding = {
            "key": key,
            "host": host,
            "port": port,
            "category": category,
            "name": name,
            "severity": severity,          # Critical / High / Medium / Low / Info
            "status": status,              # Confirmed / Potential / FalsePositive
            "evidence": evidence,
            "description": description,
            "remediation": remediation,
            "cvss": cvss,
            "references": references or [],
            "poc_request": poc_request,
            "poc_response": poc_response,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        # dedup: if Confirmed already exists, don't downgrade
        if key in self._by_key:
            existing = self._by_key[key]
            if existing["status"] == "Confirmed" and status != "Confirmed":
                return key  # keep existing Confirmed
            if existing["severity"] == "Critical" and severity != "Critical":
                finding["severity"] = existing["severity"]
        self._by_key[key] = finding
        self._save()
        return key

    def get_all(self) -> List[Dict]:
        return list(self._by_key.values())

    def get_confirmed(self) -> List[Dict]:
        return [f for f in self._by_key.values() if f["status"] == "Confirmed"]

    def set_status(self, key: str, status: str):
        if key in self._by_key:
            self._by_key[key]["status"] = status
            self._save()

    def set_poc(self, key: str, req: str, resp: str):
        if key in self._by_key:
            self._by_key[key]["poc_request"] = req
            self._by_key[key]["poc_response"] = resp[:50000]  # cap
            self._save()


# ──────────────────────────────────────────────────────────────────────
# HTTP helpers — always capture raw request/response for PoC
# ──────────────────────────────────────────────────────────────────────

DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; Pentx/1.0; +https://pentx.local)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Connection": "close",
}

def http_request(method: str, url: str, headers: Dict = None,
                 data: str = None, timeout: int = 15, verify_ssl: bool = False,
                 allow_redirects: bool = True) -> Tuple[str, str, int]:
    """
    Returns (raw_request, raw_response, status_code).
    Uses python-requests if available, else falls back to raw socket (basic).
    """
    if not REQUESTS_AVAILABLE:
        return _http_raw(method, url, headers, data, timeout, verify_ssl)

    hdrs = DEFAULT_HEADERS.copy()
    if headers:
        hdrs.update(headers)

    # Build raw request string for PoC
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    req_lines = [f"{method} {path} HTTP/1.1", f"Host: {parsed.netloc}"]
    for k, v in hdrs.items():
        req_lines.append(f"{k}: {v}")
    if data:
        req_lines.append(f"Content-Length: {len(data)}")
    req_lines.append("")
    if data:
        req_lines.append(data)
    raw_req = "\r\n".join(req_lines)

    try:
        resp = requests.request(method, url, headers=hdrs, data=data,
                                timeout=timeout, verify=verify_ssl,
                                allow_redirects=allow_redirects)
        raw_resp = f"HTTP/1.1 {resp.status_code} {resp.reason}\r\n"
        for k, v in resp.headers.items():
            raw_resp += f"{k}: {v}\r\n"
        raw_resp += "\r\n" + resp.text
        return raw_req, raw_resp, resp.status_code
    except requests.exceptions.RequestException as e:
        return raw_req, f"ERROR: {e}", 0


def _http_raw(method: str, url: str, headers: Dict, data: str,
              timeout: int, verify_ssl: bool) -> Tuple[str, str, int]:
    """Minimal raw socket HTTP for when requests is unavailable."""
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    hdrs = DEFAULT_HEADERS.copy()
    if headers:
        hdrs.update(headers)

    req_lines = [f"{method} {path} HTTP/1.1", f"Host: {parsed.netloc}"]
    for k, v in hdrs.items():
        req_lines.append(f"{k}: {v}")
    if data:
        req_lines.append(f"Content-Length: {len(data)}")
    req_lines.append("")
    if data:
        req_lines.append(data)
    raw_req = "\r\n".join(req_lines)

    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()
            if not verify_ssl:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.sendall(raw_req.encode())
        resp = b""
        sock.settimeout(timeout)
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            resp += chunk
        sock.close()
        return raw_req, resp.decode(errors="replace"), 200
    except Exception as e:
        return raw_req, f"ERROR: {e}", 0


# ──────────────────────────────────────────────────────────────────────
# Fallback: TCP Port Scanner (accurate, slow)
# ──────────────────────────────────────────────────────────────────────

def port_scan(host: str, ports: List[int], timeout: float = 2.0,
              threads: int = 100) -> List[Tuple[int, str]]:
    """
    Returns list of (port, banner) for open ports.
    Accurate but single-threaded socket connect per port (threaded).
    """
    results = []
    lock = threading.Lock()

    def scan(p):
        try:
            sock = socket.create_connection((host, p), timeout=timeout)
            banner = ""
            try:
                sock.send(b"\r\n")
                sock.settimeout(1.0)
                banner = sock.recv(1024).decode(errors="replace").strip()
            except Exception:
                pass
            sock.close()
            with lock:
                results.append((p, banner))
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(scan, ports))
    return sorted(results)


# ──────────────────────────────────────────────────────────────────────
# Fallback: Directory/File Brute (accurate, slow)
# ──────────────────────────────────────────────────────────────────────

DEFAULT_WORDLIST = [
    "admin", "login", "dashboard", "api", "config", "backup", "test", "dev",
    "staging", "phpmyadmin", "wp-admin", "wp-login.php", "xmlrpc.php",
    ".git", ".env", "config.php", "settings.py", "web.config", "server-status",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
    "actuator", "health", "metrics", "swagger", "api-docs", "graphql"
]

def dir_brute(base_url: str, wordlist: List[str] = None, threads: int = 30,
              timeout: int = 10, recursive: bool = False) -> List[Dict]:
    """
    Returns list of dicts: {url, status, length, title}.
    """
    if not REQUESTS_AVAILABLE:
        return []

    wl = wordlist or DEFAULT_WORDLIST
    results = []
    lock = threading.Lock()

    def check(path):
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            req, resp, code = http_request("GET", url, timeout=timeout)
            length = len(resp)
            title = ""
            if code < 400 and "text/html" in resp.lower()[:500]:
                try:
                    soup = BeautifulSoup(resp, "html.parser")
                    title = soup.title.string.strip() if soup.title else ""
                except Exception:
                    pass
            with lock:
                results.append({"url": url, "status": code, "length": length, "title": title})
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(check, wl))
    return sorted(results, key=lambda x: (x["status"], -x["length"]))


# ──────────────────────────────────────────────────────────────────────
# Utility: run shell command with timeout, return (stdout, stderr, rc)
# ──────────────────────────────────────────────────────────────────────

def run_cmd(cmd: str, timeout: int = 120, cwd: Path = None) -> Tuple[str, str, int]:
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              timeout=timeout, cwd=cwd)
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        return "", f"TIMEOUT after {timeout}s", 124
    except Exception as e:
        return "", f"EXCEPTION: {e}", 1


# ──────────────────────────────────────────────────────────────────────
# CLI entry: allow scripts to call helper functions
# ──────────────────────────────────────────────────────────────────────

def _cli():
    p = argparse.ArgumentParser(description="pentx common lib CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("port-scan", help="Fallback port scan")
    p_scan.add_argument("host")
    p_scan.add_argument("--ports", default="1-1000")
    p_scan.add_argument("--out-dir", default=".")

    p_dir = sub.add_parser("dir-brute", help="Fallback dir brute")
    p_dir.add_argument("url")
    p_dir.add_argument("--wordlist", default="")
    p_dir.add_argument("--out-dir", default=".")

    p_http = sub.add_parser("http", help="Raw HTTP request for PoC")
    p_http.add_argument("method", choices=["GET","POST","PUT","DELETE","OPTIONS","HEAD"])
    p_http.add_argument("url")
    p_http.add_argument("--data", default="")

    args = p.parse_args()

    if args.cmd == "port-scan":
        ports = []
        for part in args.ports.split(","):
            if "-" in part:
                a,b = map(int, part.split("-"))
                ports.extend(range(a,b+1))
            else:
                ports.append(int(part))
        open_ports = port_scan(args.host, ports)
        store = FindingsStore(Path(args.out_dir))
        for p, banner in open_ports:
            store.add(args.host, p, "network", "open-port", "Info", "Confirmed",
                      {"banner": banner}, f"Open port {p} on {args.host}")
        for p, banner in open_ports:
            print(f"{p}/tcp open  {banner}")

    elif args.cmd == "dir-brute":
        wl = []
        if args.wordlist and Path(args.wordlist).exists():
            wl = Path(args.wordlist).read_text().splitlines()
        found = dir_brute(args.url, wl)
        store = FindingsStore(Path(args.out_dir))
        for r in found:
            if r["status"] < 400:
                store.add(urlparse(args.url).hostname, 80, "web", "content-discovery",
                          "Low", "Potential", r, f"Found {r['url']} ({r['status']})")
                print(f"[{r['status']}] {r['length']}B  {r['url']}  {r['title']}")

    elif args.cmd == "http":
        req, resp, code = http_request(args.method, args.url, data=args.data or None)
        print(f"=== REQUEST ===\n{req}\n=== RESPONSE ({code}) ===\n{resp[:5000]}")

if __name__ == "__main__":
    _cli()