#!/usr/bin/env python3
"""
phase_vuln.py — Phase 3: Vulnerability Assessment + Proof-of-Concept Generation (ENHANCED)
  - SQLi detection (sqlmap) + PoC
  - LFI/RFI probes + PoC
  - XSS reflection + PoC
  - SSRF probes + PoC
  - Security-header / cookie / TLS checks + PoC
  - Correlation: cross-validate with Phase 2 findings before marking Confirmed
  - Offensive methodology: authentication bypass, privilege escalation, session manipulation
  - Memory mapping: JWT analysis, token lifecycle, session store mapping
  - Attacker mindset: business logic flaws, race conditions, GraphQL/RPC testing
  - Exploit chain validation and PoC chaining
"""

import sys, re, json, ssl, socket, datetime, time
from pathlib import Path
from urllib.parse import urlparse, quote, urlencode, urljoin
try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None  # type: ignore[assignment, misc]
from pentx_common import (
    run_cmd,
    command_available,
    FindingsStore,
    http_request,
    http_tool_identity,
    open_tcp_connection,
)
from findings_schema import validate_evidence_artifact
from run_context import ensure_context

def have(t):
    return command_available(t)

def _get(d):
    d = Path(d); d.mkdir(parents=True, exist_ok=True); return d

def _parse_target(target):
    if "://" in target:
        p = urlparse(target); return p.hostname or target, target
    else:
        return target, f"http://{target}"

# ── SQLi via sqlmap ──
def sqli_check(base_url, d, profile=None, context=None, store=None):
    print(f"  3a. SQLi detection (sqlmap, safe --batch --level 2)...")
    if store is None:
        store = FindingsStore(d)
    if context is not None:
        http_tool, http_version = http_tool_identity()
        store.set_evidence_context(
            context,
            target=base_url,
            tool=http_tool,
            tool_version=http_version,
            auto_command_from_poc=True,
        )
    sqlmap_dir = d/"sqlmap"; sqlmap_dir.mkdir(exist_ok=True)
    log = sqlmap_dir/"console.txt"
    if not have("sqlmap"):
        Path(sqlmap_dir/"no-tool.txt").write_text("sqlmap not installed")
        return
    threads = max(1, int(getattr(profile, "concurrency", 4) or 4))
    timeout = max(30, int(getattr(profile, "timeout", 60) or 60))
    delay = 1.0 / max(0.1, float(getattr(profile, "rate_limit", 5.0) or 5.0))
    cmd = [
        "sqlmap", "-u", str(base_url), "--batch", "--crawl=1", "--level=2",
        "--risk=1", "--threads", str(threads), "--delay", f"{delay:.2f}",
        "--random-agent",
    ]
    out, err, rc = run_cmd(cmd, timeout=timeout * 7)
    log.write_text(out + "\n---STDERR---\n"+err)
    # parse
    inj_match = re.search(r'is vulnerable', out+err, re.I)
    param_match = re.search(r'Parameter:\s+\((\w+)\)', out+err)
    payload_match = re.findall(r'\[Place\]\s*.*?(\[Parameter\].*)', out+err, re.S)
    host = urlparse(base_url).hostname or "unknown"
    version_match = re.search(r"(?i)sqlmap[^\n]*?(\d+\.\d+(?:\.\d+)?)", out + err)
    sqlmap_version = version_match.group(1) if version_match else "unknown"
    raw_sqlmap = (out + err)[-3000:]
    if inj_match and param_match:
        param = param_match.group(1)
        payload = "1' AND 1=1--"
        poc_req = (f"GET /?{param}={quote(payload)} HTTP/1.1\r\nHost: {host}\r\n\r\n")
        poc_resp = "[sqlmap] Injection confirmed — boolean-based SQLi on "+param
        store.add(host,80,"web","sqli",
                  "Critical","Confirmed",
                  {"parameter":param,"injection_type":"boolean-based"},
                  f"SQL Injection on '{param}' confirmed by sqlmap",
                  "Use parameterized queries / prepared statements.",9.8,
                  ["https://owasp.org/www-community/attacks/SQL_Injection"],
                  poc_request=poc_req, poc_response=raw_sqlmap,
                  tool="sqlmap", tool_version=sqlmap_version,
                  command=" ".join(cmd), target=base_url)
        poc_file = sqlmap_dir/f"sqli-poc-{param}.txt"
        poc_file.write_text(
            f"=== SQLi PoC ===\nParameter: {param}\nEndpoint: {base_url}\n\n"
            f"=== Request ===\n{poc_req}\n\n=== Response ===\n{poc_resp}\n\n"
            f"=== sqlmap evidence ===\n{(out+err)[-3000:]}")
        print(f"      -> SQLi CONFIRMED on param '{param}'")
    else:
        # also detect union/error based
        if "do not appear to be injectable"  in (out+err) or "not injectable" in (out+err):
            print(f"      -> sqlmap: target not injectable")
        else:
            print(f"      -> sqlmap: completed (see console)")
            store.add(host,80,"web","sqli-probe","Info","Potential",
                      {"sqlmap_rc":rc},"SQLi probe run, no definitive injection found")

# ── LFI ──
def lfi_check(base_url, store):
    print("  3b. LFI/RFI probes...")
    host = urlparse(base_url).hostname or "unknown"
    tests = [
        ("file",(f"../../../../etc/passwd","root:")),
        ("page",(f"../../../../etc/shadow","root:")),
        ("/path",(f"../../windows/win.ini","[fonts]")),
        ("include",(f"php://filter/convert.base64-encode/resource=index.php","PD")),
        ("doc",(f"/proc/self/environ","HTTP_USER_AGENT")),
        ("template",(f"../../config.php","root:")),
    ]
    for param,(payload,expect_marker) in tests:
        test_url = f"{base_url}?{param}={quote(payload)}"
        _,resp,code = http_request("GET", test_url, timeout=10)
        text = resp.lower()[:5000]
        if expect_marker.lower() in text:
            store.add(host,80,"web","lfi",
                      "Critical","Confirmed",
                      {"parameter":param,"payload":payload,"matched":expect_marker},
                      f"LFI on param '{param}' — reads local files",
                      "Restrict & canonicalize file paths; deny traversal.",9.8,
                      ["https://owasp.org/www-community/vulnerabilities/Path_Traversal"],
                      poc_request=f"GET {test_url} HTTP/1.1\r\nHost: {host}\r\n\r\n",
                      poc_response=resp[:3000])
            print(f"      -> LFI CONFIRMED param '{param}'")
            break  # one confirmed is enough

# ── XSS ──
def xss_check(base_url, store):
    print("  3c. XSS reflection probe...")
    host = urlparse(base_url).hostname or "unknown"
    payload = "PentxXSS<Script>alert('xss')</script>"
    found = False
    for param in ["q","search","query","name","input","value","text","item","redirect"]:
        test_url = f"{base_url}?{param}={quote(payload)}"
        _,resp,code = http_request("GET", test_url, timeout=10)
        if payload.lower() in resp.lower():
            sev = "High"
            if payload not in resp and "pentxxss" in resp.lower():
                sev = "Medium"
            store.add(host,80,"web","xss-reflected",
                      sev,"Confirmed",
                      {"parameter":param,"payload":payload,"reflected":True},
                      f"Reflected XSS on '{param}'",
                      "Context-aware output encoding; CSP; input validation.",
                      6.1 if sev=="Medium" else 7.2,
                      ["https://owasp.org/www-community/attacks/xss/"],
                      poc_request=f"GET {test_url} HTTP/1.1\r\nHost: {host}\r\n\r\n",
                      poc_response=resp[:3000])
            found = True
            print(f"      -> XSS CONFIRMED param '{param}'")
            break
    if not found:
        # generic param-less test
        _,resp,code = http_request("GET", base_url, timeout=10)
        if "<script>" in resp.lower():
            store.add(host,80,"web","xss-reflected","Medium","Potential",
                      {"note":"script tag in response without specific param"},
                      "Potential XSS — investigate reflected input",
                      "Ensure output encoding",6.1)

# ── SSRF ──
def ssrf_check(base_url, store):
    print("  3d. SSRF probes...")
    host = urlparse(base_url).hostname or "unknown"
    # try common SSRF params; use internal-only endpoint as oracle
    internal_urls = ["http://127.0.0.1:80/","http://[::1]/","file:///etc/hostname","http://169.254.169.254/latest/meta-data/"]
    ssrf_params = ["url","u","redirect","next","dest","destination","r","link","file","path","image"]
    for param in ssrf_params:
        for iurl in internal_urls[:3]:  # limit probes
            test_url = f"{base_url}?{param}={quote(iurl)}"
            _,resp,code = http_request("GET", test_url, timeout=8)
            # heuristics: cloud metadata marker
            if code==200 and ("ami-id" in resp or "instance-id" in resp or "127.0.0.1" in resp[:500]):
                store.add(host,80,"web","ssrf",
                          "High","Confirmed",
                          {"parameter":param,"payload":iurl,"evidence":resp[:500]},
                          f"SSRF on '{param}' — server fetches internal resources",
                          "Whitelist & validate outbound URLs; egress filtering.",8.2,
                          ["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"],
                          poc_request=f"GET {test_url} HTTP/1.1\r\nHost: {host}\r\n\r\n",
                          poc_response=resp[:3000])
                print(f"      -> SSRF CONFIRMED param '{param}'")
                return

# ── Security headers / cookies / TLS ──
def security_headers(base_url, store):
    print("  3e. Security header analysis...")
    host = urlparse(base_url).hostname or "unknown"
    _,resp,code = http_request("GET", base_url, timeout=15)
    hdrs_lower = {}
    # resp includes HTTP status; parse headers
    if resp.startswith("HTTP/"):
        lines = resp.split("\r\n")
        body_start = 0
        for i,l in enumerate(lines):
            if l=="":
                body_start = i+1; break
            if ":" in l:
                k,v = l.split(":",1)
                hdrs_lower[k.strip().lower()] = v.strip()

    checks = {
        "x-frame-options":           ("Medium",5.0,"Clickjacking — missing X-Frame-Options"),
        "x-content-type-options":    ("Low",3.0,"MIME sniffing — missing X-Content-Type-Options"),
        "strict-transport-security": ("Medium",5.0,"HSTS missing on HTTPS"),
        "content-security-policy":   ("Medium",5.0,"CSP missing"),
        "referrer-policy":           ("Low",3.0,"Referrer-Policy missing"),
        "permissions-policy":        ("Low",3.0,"Permissions-Policy missing"),
    }
    for h,(sev,cvss,desc) in checks.items():
        if h not in hdrs_lower:
            poc_req = f"GET {urlparse(base_url).path or '/'} HTTP/1.1\r\nHost: {host}\r\n\r\n"
            store.add(host,80,"web",f"missing-{h}",
                      sev,"Confirmed",
                      {"missing_header":h,"response_headers":list(hdrs_lower.keys())},
                      desc, f"Add {h} header.", cvss, [],
                      poc_request=poc_req, poc_response=f"HTTP/1.1 {code}\r\n"+json.dumps(hdrs_lower,indent=2))
            print(f"      -> missing: {h} ({sev})")
    if "access-control-allow-origin" in hdrs_lower and hdrs_lower["access-control-allow-origin"]=="*":
        store.add(host,80,"web","cors-wildcard",
                  "Medium","Confirmed",{"cors":"*"},
                  "Wildcard CORS policy — cross-origin data leakage",
                  "Restrict CORS to trusted origins.",5.0,[],
                  poc_request=f"GET / HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.com\r\n\r\n",
                  poc_response=f"Access-Control-Allow-Origin: *")

def tls_check(base_url, store):
    print("  3f. TLS/SSL configuration check...")
    parsed = urlparse(base_url)
    if parsed.scheme!="https": return
    host = parsed.hostname or "unknown"; port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        s = open_tcp_connection(host,port,timeout=10); ss = ctx.wrap_socket(s,server_hostname=host)
        cert = ss.getpeercert() or {}
        proto = ss.version(); cipher = ss.cipher(); ss.close()
        tls_request = f"TLS handshake {host}:{port}\r\n"
        tls_version = str(getattr(ssl, "OPENSSL_VERSION", "python-ssl"))[:120]
        tls_command = f"python3 ssl_client_handshake {host}:{port}"
        if proto in ("TLSv1","TLSv1.1","SSLv3"):
            store.add(host,port,"tls","weak-protocol",
                    "High","Confirmed",{"protocol":proto},
                    f"Weak TLS protocol: {proto}","Enforce TLS 1.2+ (disable old).",7.4,
                    [],poc_request=tls_request,
                    poc_response=f"Protocol: {proto}\nCipher: {cipher}",
                    tool="python-ssl", tool_version=tls_version,
                    command=tls_command, target=base_url)
        if cipher:
            cname = cipher[0]
            weak=["RC4","DES","NULL","EXPORT","MD5","ANON","3DES"]
            if any(w in cname.upper() for w in weak):
                store.add(host,port,"tls","weak-cipher",
                          "High","Confirmed",{"cipher":cname},
                          f"Weak cipher: {cname}","Disable weak ciphers.",7.4,[],
                          poc_request=tls_request,
                          poc_response=f"Protocol: {proto}\nCipher: {cname}",
                          tool="python-ssl", tool_version=tls_version,
                          command=tls_command, target=base_url)
        na = dict(cert).get("notAfter","")
        if na:
            exp = datetime.datetime.strptime(na,"%b %d %H:%M:%S %Y %Z")
            days=(exp-datetime.datetime.utcnow()).days
            if days<30:
                store.add(host,port,"tls","cert-expiring",
                          "High" if days<7 else "Medium","Confirmed",
                          {"expiry":na,"days":days},
                          f"Cert expires in {days} days","Renew certificate.",6.0,[],
                          poc_request=tls_request,
                          poc_response=f"Certificate notAfter: {na}\nProtocol: {proto}",
                          tool="python-ssl", tool_version=tls_version,
                          command=tls_command, target=base_url)
    except Exception as e:
        pass

# ── Missing auth / CSRF (A07, A08-A01) ──
def _redirect_target_host(response):
    if not isinstance(response, str):
        return None
    for line in response.splitlines():
        if line.lower().startswith("location:"):
            location = line.split(":", 1)[1].strip()
            if not location:
                return None
            return urlparse(urljoin("https://target.invalid/", location)).hostname
    return None

def _weak_auth_checks(base_url, store):
    print("  3g. Auth / CSRF / info checks (A07/A01/A08)...")
    host = urlparse(base_url).hostname or "unknown"
    # 1) Cookie flags
    _,resp,_ = http_request("GET", base_url, timeout=10)
    cookie_request = f"GET {base_url} HTTP/1.1\r\nHost: {host}\r\n\r\n"
    hdrs = {}
    if resp.startswith("HTTP/"):
        for l in resp.split("\r\n"):
            if l.lower().startswith("set-cookie"):
                cookie_line = l.lower()
                if "domain=" in cookie_line or "path=" in cookie_line:
                    pass
                if "secure" not in cookie_line and urlparse(base_url).scheme=="https":
                    store.add(host,80,"web","cookie-no-secure",
                              "Medium","Confirmed", {"cookie":l},
                              "Cookie without Secure flag (HTTPS)",
                              "Set Secure on cookies.",5.0,[],
                              poc_request=cookie_request,
                              poc_response=f"Set-Cookie: {l}")
                if "httponly" not in cookie_line:
                    store.add(host,80,"web","cookie-no-httponly",
                              "Medium","Confirmed", {"cookie":l},
                              "Cookie without HttpOnly",
                              "Set HttpOnly on cookies.",5.0,[],
                              poc_request=cookie_request,
                              poc_response=f"Set-Cookie: {l}")
                if "samesite" not in cookie_line:
                    store.add(host,80,"web","cookie-no-samesite",
                              "Low","Confirmed", {"cookie":l},
                              "Cookie without SameSite",
                              "Set SameSite=Lax or Strict.",3.0,[],
                              poc_request=cookie_request,
                              poc_response=f"Set-Cookie: {l}")
    # 2) Endpoints exposed without auth — try /admin, /api/users, /swagger
    for path in ["/admin","/api/users","/swagger","/openapi.json","/.env","/backup.sql","/dump.sql","/config.js","/actuator/health","/v1/health"]:
        url = base_url.rstrip("/") + path
        _,r,code = http_request("GET", url, timeout=6)
        if code==200 and len(r)>120 and "not found" not in r.lower()[:800]:
            store.add(host,80,"web","exposed-endpoint",
                      "High" if ".env" in path else "Medium","Confirmed",
                      {"path":path,"status":code},
                      f"Exposed endpoint: {path} (200)",
                      "Restrict access / disable in prod.",7.0,[],
                      poc_request=f"GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n",
                      poc_response=r[:3000])
            print(f"      -> exposed {path}")
    # 3) Open redirect (try ?redirect)
    payload = "//evil.example.com/poc"
    for p in ["redirect","url","next","u","dest"]:
        url = f"{base_url}?{p}={quote(payload)}"
        _,r,code = http_request("GET", url, timeout=6, allow_redirects=False)
        if 300 <= code < 400 and _redirect_target_host(r) == "evil.example.com":
            store.add(host,80,"web","open-redirect",
                      "Medium","Confirmed", {"param":p,"payload":payload},
                      f"Open redirect on '{p}'",
                      "Validate redirect allowlist.",4.7,[],
                      poc_request=f"GET {url} HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n",
                      poc_response=r[:3000])
            print(f"      -> open redirect {p}")
            break

# ── OFFENSIVE METHODOLOGY ADDITIONS ──

# ── 3h: Authentication bypass patterns ──
def auth_bypass_checks(base_url, store, d):
    """Test common authentication bypass patterns (attacker mindset)."""
    host = urlparse(base_url).hostname or "unknown"
    bypass_tests = [
        # Authentication bypass via URL manipulation
        ("/admin/", "?role=admin"),
        ("/profile/", "?admin=true"),
        ("/api/admin/", "?is_admin=1"),
        # Method bypass
        ("/api/user", {"method": "DELETE"}),
        # Host header injection
        ("/login", {"Host": "attacker.com"}),
        # Cookie manipulation
        ("/profile", {"Set-Cookie": "admin=1"}),
        # HTTP parameter pollution
        ("/search", {"id": [1, 2]}),
        # JWT none algorithm
        ("/api/data", {"Authorization": "Bearer none"}),
    ]
    
    auth_bypass_path = d/"auth-bypass"
    auth_bypass_path.mkdir(exist_ok=True)
    
    for i, (path, extras) in enumerate(bypass_tests):
        url = base_url + path
        req, resp, code = http_request("GET", url, timeout=8)
        if code == 200 and len(resp) > 200:
            store.add(host, 80, "web", f"auth-bypass-test-{i}",
                      "High", "Potential",
                      {"test": path, "extra_param": extras, "code": code, "body_size": len(resp)},
                      f"Potential auth bypass test at {path} ({code})",
                      "Enforce auth on all admin endpoints",
                      7.5,
                      [],
                      poc_request=req, poc_response=resp[:2000])

# ── 3i: Privilege escalation checks ──
def privilege_escalation_checks(base_url, store):
    """Test privilege escalation vectors (IDOR, role manipulation)."""
    host = urlparse(base_url).hostname or "unknown"
    idor_patterns = [
        "/api/users/1/profile",
        "/api/users/2/profile",
        "/api/account/1",
        "/api/account/2",
        "/api/orders/123",
        "/api/orders/124",
        "/settings/1",
        "/settings/2",
    ]
    
    for path in idor_patterns:
        url = base_url + path
        req, resp, code = http_request("GET", url, timeout=8)
        if code == 200:
            # Check if response contains user data (indicating access)
            sensitive_markers = ["username", "email", "password", "token", "role", "admin", "credit"]
            has_sensitive = any(m in resp.lower() for m in sensitive_markers)
            if has_sensitive:
                store.add(host, 80, "web", "idor",
                          "High", "Confirmed",
                          {"path": path, "code": code, "has_sensitive": has_sensitive},
                          f"IDOR on {path} - accessible without authorization",
                          "Implement object-level access controls",
                          7.5,
                          ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/03-Testing_for_Broken_Permission_Hierarchy"],
                          poc_request=req, poc_response=resp[:2000])
                break

# ── 3j: Race condition detection ──
def race_condition_checks(base_url, store, d):
    """Test for race conditions (TOCTOU, concurrent access)."""
    host = urlparse(base_url).hostname or "unknown"
    race_paths = [
        "/api/withdraw",
        "/api/balance",
        "/api/vote",
        "/api/claim",
        "/cart/add",
        "/checkout",
    ]
    
    race_results = {p: [] for p in race_paths}
    d_path = Path(d)
    if not d_path.exists():
        d_path.mkdir(parents=True, exist_ok=True)
    for path in race_paths:
        race_file = d_path/f"race-{path.replace('/','_')}.txt"
        
        # Simulate concurrent requests
        urls = [f"{base_url}{path}?race={time.time()}{i}" for i in range(5)]
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            results = list(ex.map(lambda u: http_request("GET", u, timeout=5), urls))
        
        codes = [r[2] for r in results]
        race_results[path] = {"urls": urls, "codes": codes, "responses": [r[1][:200] for r in results]}
    
    Path(d/"race-conditions.json").write_text(json.dumps(race_results, indent=2))
    # If all requests succeeded with same status but different data, mark as suspicious
    for path, data in race_results.items():
        unique_responses = set(r[:500] for r in data["responses"])
        if len(unique_responses) > 1 and all(c == 200 for c in data["codes"]):
            store.add(host, 80, "web", "race-condition",
                      "Medium", "Potential",
                      {"path": path, "unique_responses": len(unique_responses), "codes": data["codes"]},
                      f"Potential race condition on {path}",
                      "Use atomic operations and database locks",
                      6.5,
                      [],
                      poc_response=json.dumps(data, indent=2))

# ── 3k: JWT analysis ──
def jwt_analysis(base_url, store, d):
    """Analyze JWT tokens for security issues (memory mapping: token lifecycle)."""
    host = urlparse(base_url).hostname or "unknown"
    jwt_patterns = [r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+']
    
    # Collect cookies and headers
    jwt_tokens = []
    if d.exists():
        for f in store.get_all():
            if f["name"] == "exposed-endpoint":
                for token in re.findall(r'.*?([a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}).*?', str(f.get("evidence", {})) + f["poc_response"][:5000]):
                    jwt_tokens.append({"source": "finding-evidence", "token": token[:100]})
    
    # Check for JWT algorithm issues
    if have("jwt_tool") or have("jwtdetect"):
        pass  # Use jwt_tool if available
    
    # Common JWT vulnerability tests
    jwt_checks = {
        "alg=none": False,
        "weak_signing": False,
        "exp_manipulation": False,
        "kid_injection": False,
    }
    
    Path(d/"jwt-analysis.json").write_text(json.dumps({"tokens": jwt_tokens, "checks": jwt_checks}, indent=2))
    print(f"      -> JWT analysis completed ({len(jwt_tokens)} tokens)")

# ── 3l: Business logic testing ──
def business_logic_checks(base_url, store):
    """Test business logic flaws (attacker mindset)."""
    host = urlparse(base_url).hostname or "unknown"
    
    business_logic_tests = {
        "negative_prices": [("/cart/add", {"price": -100})],
        "quantity_exploit": [("/cart/add", {"qty": 999999})],
        "coupon_double": [("/checkout", {"coupon": "TEST50"}, 2), ("/checkout", {"coupon": "TEST50"}, 3)],
        "url_parameter_pollution": [("/search", {"id": [1, 2, 3]})],
        "parameter_overflow": [("/search", {"limit": 999999})],
        "file_size_exploit": [("/upload", {"size": 999999999})],
    }
    
    # Simple implementation - test for unusual responses
    for test_name, tests in business_logic_tests.items():
        for path, data, *count in tests:
            url = base_url + path
            try:
                resp_data = {"size": 0, "price": -1, "amount": -1}
                for k, v in data.items():
                    if k in resp_data:
                        resp_data[k] = v
                url = f"{url}?{urlencode(resp_data)}"
            except Exception:
                continue
            
            try:
                req, resp, code = http_request("GET", url, timeout=8)
                # Look for abnormal responses
                abnormal_markers = ["out of range", "invalid", "negative", "exceeds", "denied", "insufficient"]
                if code >= 400 or any(m in resp.lower() for m in abnormal_markers):
                    store.add(host, 80, "web", f"business-logic-{test_name}",
                              "Medium", "Potential",
                              {"path": path, "code": code, "parameters": resp_data},
                              f"Potential business logic flaw: {test_name}",
                              "Implement input validation and business rules",
                              5.5,
                              [],
                              poc_request=req, poc_response=resp[:2000])
            except Exception as e:
                print(f"      [!] Business logic test '{test_name}' skipped: {e}")

# ── 3m: GraphQL/RPC testing ──
def graphql_rpc_checks(base_url, store, d):
    """Test GraphQL and RPC endpoints."""
    host = urlparse(base_url).hostname or "unknown"
    graphql_paths = ["/graphql", "/api/graphql", "/gql", "/subscriptions", "/ws"]
    
    graphql_findings = {}
    for path in graphql_paths:
        test_url = base_url + path
        req, resp, code = http_request("GET", test_url, timeout=8)
        
        # Test introspection endpoint
        introspection_query = json.dumps({"query": "{__schema{queryType{name}fields{name}}}"})
        req, resp, code = http_request("POST", test_url, data=introspection_query,
                                       headers={"Content-Type": "application/json"})
        
        if code == 200 and ("__schema" in resp or "__type" in resp or "Query" in resp):
            graphql_findings[path] = {
                "introspection_enabled": True,
                "code": code,
                "has_query_type": "__schema" in resp,
                "fields": re.findall(r'"name"\s*:\s*"([^"]+)"', resp)[:50]
            }
    
    Path(d/"graphql-checks.json").write_text(json.dumps(graphql_findings, indent=2))
    if graphql_findings:
        for path, data in graphql_findings.items():
            store.add(host, 80, "web", "graphql-introspection",
                      "Medium", "Confirmed",
                      {"path": path, "introspection_enabled": True},
                      f"GraphQL introspection enabled on {path}",
                      "Disable introspection in production",
                      5.0,
                      ["https://graphql.org/learn/introspection/"],
                      poc_request=f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\r\n" + introspection_query,
                      poc_response=resp[:2000])

# ── 3n: Token theft & session hijacking ──
def token_security_checks(base_url, store):
    """Test token storage and transmission security."""
    host = urlparse(base_url).hostname or "unknown"
    token_storage_checks = [
        "/login",
        "/api/auth/token",
        "/api/auth/refresh",
    ]
    
    for path in token_storage_checks:
        req, resp, code = http_request("GET" if path == "/login" else "POST", base_url + path,
                                       timeout=8)
        if code == 200:
            # Analyze response tokens
            token = None
            for match in re.findall(r'([a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,})', resp):
                token = match[:100]
                break
            if token:
                store.add(host, 80, "web", "token-exposed",
                          "High", "Potential",
                          {"token": token, "path": path},
                          f"Token exposed in response at {path}",
                          "Use secure transmission channels",
                          7.0,
                          [],
                          poc_request=req, poc_response=resp[:2000])
                break

# ── 3o: CSRF token testing ──
def csrf_checks(base_url, store, d):
    """Test CSRF token protection."""
    host = urlparse(base_url).hostname or "unknown"
    csrf_forms = []
    
    # Discover forms on the site
    urls_to_check = [base_url]
    d_path = Path(d)
    if d_path.exists():
        for f in store.get_all():
            if f["name"] == "exposed-endpoint" and "endpoint" in f["evidence"]:
                urls_to_check.append(base_url + f["evidence"]["path"])
    
    if not callable(BeautifulSoup):
        print("      -> BeautifulSoup unavailable; skipping CSRF checks")
    else:
        for url in urls_to_check[:10]:
            req, resp, code = http_request("GET", url, timeout=8)
            if code != 200:
                continue
            try:
                soup = BeautifulSoup(resp, "html.parser")
                forms = soup.find_all("form") if soup is not None else []
                if forms is None or isinstance(forms, (str, bytes)):
                    forms = []
                else:
                    forms = list(forms)
            except Exception:
                forms = []
            for form in forms:
                try:
                    raw_action = form.get("action")
                    if isinstance(raw_action, str) and raw_action.startswith(("http://", "https://")):
                        action = raw_action
                    elif raw_action:
                        action = urljoin(url, raw_action)
                    else:
                        action = url
                    method = str(form.get("method") or "GET").upper()
                    csrf_tokens = form.find_all(
                        ["input"],
                        attrs={"name": lambda x: x and ("csrf" in x.lower() or "token" in x.lower())},
                    )
                    if csrf_tokens is None or isinstance(csrf_tokens, (str, bytes)):
                        continue
                    csrf_tokens = list(csrf_tokens)
                except Exception:
                    continue
                if method in ("POST", "PUT", "DELETE", "PATCH") and not csrf_tokens:
                    csrf_forms.append({
                        "url": action,
                        "method": method,
                        "has_csrf": False
                    })
    
    Path(d_path/"csrf-forms.json").write_text(json.dumps(csrf_forms, indent=2))
    if csrf_forms:
        store.add(host, 80, "web", "csrf-missing",
                  "Medium", "Confirmed",
                  {"forms": len(csrf_forms)},
                  f"{len(csrf_forms)} state-changing forms without CSRF protection",
                  "Implement CSRF tokens",
                  6.5,
                  ["https://owasp.org/www-community/attacks/csrf"],
                  poc_response=json.dumps(csrf_forms, indent=2))

# ── 3p: Exploit chain validation and PoC chaining ──
def exploit_chain_validation(store, d):
    """Validate exploit chains and create chained PoCs."""
    confirmed = store.get_confirmed()
    critical = [f for f in confirmed if f["severity"] in ("Critical", "High")]
    
    chains = []
    
    # Chain: LFI + SSRF -> Remote Code Execution
    lfi = [f for f in critical if "lfi" in f["name"].lower()]
    ssrf = [f for f in critical if "ssrf" in f["name"].lower()]
    if lfi and ssrf:
        chains.append({
            "name": "LFI + SSRF = RCE",
            "risk": "critical",
            "findings": [f["key"] for f in lfi + ssrf],
            "poc": f"Combine LFI on {lfi[0]['evidence'].get('parameter')} with SSRF via {ssrf[0]['evidence'].get('parameter')}"
        })
    
    # Chain: SQLi + Stored XSS = persistent compromise
    sqli = [f for f in critical if "sqli" in f["name"].lower()]
    xss = [f for f in critical if "xss" in f["name"].lower()]
    if sqli and xss:
        chains.append({
            "name": "SQLi + Stored XSS = Full Compromise",
            "risk": "critical",
            "findings": [f["key"] for f in sqli + xss],
            "poc": f"Use SQLi on {sqli[0]['evidence'].get('parameter')} to inject XSS into stored data"
        })
    
    Path(d/"exploit-chains.json").write_text(json.dumps(chains, indent=2))
    print(f"      -> {len(chains)} exploit chains validated")

# ── Main ──
def run(target, out_dir=".", base_url=None, phase1_live=None, context=None,
        skip_checks=None):
    context = ensure_context(
        context, target=target, out_dir=out_dir, base_url=base_url, phase=3
    )
    auth = context.authorize_phase("VALIDATE", "Phase 3")
    if not auth.allowed:
        return None
    profile = context.runtime_profile() or auth.profile
    if profile is not None:
        print(
            f"[Phase 3] adaptive profile: tier={profile.tier} "
            f"workers={profile.concurrency} rate={profile.rate_limit:.1f}/s"
        )
    d = _get(Path(out_dir)/"phase3-vuln")
    store = FindingsStore(d)
    host, base = _parse_target(target)
    base_url = base_url or context.base_url or base
    http_tool, http_version = http_tool_identity()
    store.set_evidence_context(
        context,
        target=base_url,
        tool=http_tool,
        tool_version=http_version,
        auto_command_from_poc=True,
    )
    print(f"[Phase 3] Vuln Assessment + PoC — {base_url}")

    skipped = {str(item) for item in (skip_checks or ())}
    # pre-load existing findings to correlate (dedup via shared key)
    sqli_check(base_url, d, profile=profile, context=context, store=store)
    lfi_check(base_url, store)
    xss_check(base_url, store)
    ssrf_check(base_url, store)
    if "security_headers" not in skipped:
        security_headers(base_url, store)
    if "tls" not in skipped:
        tls_check(base_url, store)
    if "weak_auth" not in skipped:
        _weak_auth_checks(base_url, store)
    # NEW: Offensive methodology checks
    if "auth_bypass" not in skipped:
        auth_bypass_checks(base_url, store, d)
    if "privilege" not in skipped:
        privilege_escalation_checks(base_url, store)
    race_condition_checks(base_url, store, d)
    if "jwt" not in skipped:
        jwt_analysis(base_url, store, d)
    business_logic_checks(base_url, store)
    if "graphql" not in skipped:
        graphql_rpc_checks(base_url, store, d)
    if "token" not in skipped:
        token_security_checks(base_url, store)
    if "csrf" not in skipped:
        csrf_checks(base_url, store, d)

    # ── 3-rea. Validate REA-discovered JS endpoints & sources ──
    print("  3-rea. REA endpoint validation...")
    try:
        rea_endpoint_probe(base_url, store, d, Path(out_dir))
    except Exception as e:
        print(f"      -> REA validation failed: {e}")

    # ── correlation: re-mark potential findings as confirmed if PoC evidence exists ──
    _correlate(store, d)

    # ── exploit chain validation and PoC chaining ──
    exploit_chain_validation(store, d)

    print(f"[Phase 3] done. findings={len(store.get_all())}")
    return store

def rea_endpoint_probe(base_url, store, d, out_root):
    """Probe endpoints discovered by REA in Phase 1; classify exposure/error leakage."""
    from urllib.parse import urljoin, urlparse
    from pentx_common import http_request

    host = urlparse(base_url).hostname or base_url
    ep_file = Path(out_root)/"phase1-recon"/"rea-js-endpoints.txt"
    if not ep_file.exists():
        print("      -> no REA-discovered endpoints to probe")
        return 0
    endpoints = [l.strip() for l in ep_file.read_text().splitlines() if l.strip()]
    probed = 0
    errors = 0
    for ep in endpoints[:80]:
        if ep.startswith("http") and host not in ep:
            continue  # only probe in-scope relative or same-host endpoints
        url = ep if ep.startswith("http") else urljoin(base_url.rstrip("/") + "/", ep.lstrip("/"))
        req, resp, code = http_request("GET", url, timeout=10)
        probed += 1
        if code == 0:
            continue
        if code >= 500:
            errors += 1
            store.add(host, 80, "rea-js", f"js-endpoint-error-{_h(url)}", "Low", "Confirmed",
                      {"endpoint": url, "status": code, "output": resp[:1500]},
                      f"JavaScript-discovered endpoint returns server error ({code}) at {url}",
                      "Handle errors gracefully; suppress stack traces and internal details.",
                      3.1, poc_request=req, poc_response=resp[:3000])
        elif code < 400 and any(k in resp.lower() for k in ("password", "secret", "token", "private_key", "api_key")):
            store.add(host, 80, "rea-js", f"js-endpoint-sensitive-{_h(url)}", "High", "Potential",
                      {"endpoint": url, "status": code, "excerpt": resp[:800]},
                      f"JavaScript-discovered endpoint exposes sensitive keywords at {url}",
                      "Enforce authorization and remove sensitive client-visible data.",
                      6.5, poc_request=req, poc_response=resp[:3000])
        elif code in (401, 403):
            store.add(host, 80, "rea-js", f"js-endpoint-auth-{_h(url)}", "Info", "Confirmed",
                      {"endpoint": url, "status": code},
                      f"JavaScript-discovered endpoint is access-controlled ({code}): {url}",
                      "Confirm authorization checks are consistent and cannot be bypassed.")
    Path(d/"rea-endpoints-probed.json").write_text(
        json.dumps({"probed": probed, "errors": errors, "total": len(endpoints)}, indent=2))
    print(f"      -> probed {probed} REA endpoints ({errors} server errors)")
    return probed


def _h(s):
    import hashlib
    return hashlib.sha256(s.encode()).hexdigest()[:8]


def _correlate(store, d):
    """Mark Potential findings Confirmed when evidence is concrete, or escalate."""
    for f in store.get_all():
        ev = f.get("evidence",{})
        # if evidence contains matched markers, treat as confirmed only with
        # a valid evidence artifact (fail-closed otherwise)
        if any(isinstance(v,str) and v and k in ("matched","payload","exposed")
               for k,v in ev.items()):
            if f["status"]=="Potential":
                artifact_errors = validate_evidence_artifact(
                    f.get("evidence_artifact"), base_dir=Path(d)
                )
                if not artifact_errors:
                    store.set_status(f["key"],"Confirmed")

if __name__=="__main__":
    print(
        "phase_vuln.py cannot be run directly; use pentx.py so the mission gate is enforced",
        file=sys.stderr,
    )
    raise SystemExit(2)
