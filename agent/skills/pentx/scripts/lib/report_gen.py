#!/usr/bin/env python3
"""
report_gen.py — Phase 5: Consolidated VAPT Reporting
  - Merges findings across all phases (JSONL files in output/*/findings.jsonl)
  - Deduplicates by key, keeps highest severity / Confirmed status
  - Generates: output/report.md (technical), output/report.html (exec + tech),
               output/exec-summary.md (leadership), output/findings.csv,
               output/findings.sarif, output/poc-*-full.txt
  - Categorizes: Confirmed / Potential / Informational
"""

import sys, json, glob, re, os, csv, io
from pathlib import Path
from datetime import datetime, timezone

SEV_ORDER = {"Critical":0,"High":1,"Medium":2,"Low":3,"Info":4}
SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}
CSV_FIELDS = (
    "key", "host", "port", "category", "name", "severity", "status",
    "confidence", "capability", "cvss", "source_action", "phases",
    "description", "remediation", "references", "evidence",
)

def load_all(findings_dirs):
    merged = {}
    for d in findings_dirs:
        path = Path(d)/"findings.jsonl"
        if not path.exists(): continue
        for line in path.read_text().splitlines():
            line=line.strip()
            if not line: continue
            try: f = json.loads(line)
            except: continue
            k = f["key"]
            if k in merged:
                old = merged[k]
                # keep confirmed, keep higher severity
                if f["status"]=="Confirmed" and old["status"]!="Confirmed":
                    merged[k] = f
                elif SEV_ORDER.get(f["severity"],9) < SEV_ORDER.get(old["severity"],9):
                    old["severity"] = f["severity"]
                # keep PoC if existing is empty
                if f.get("poc_request") and not old.get("poc_request"):
                    old["poc_request"]=f["poc_request"]
                    old["poc_response"]=f["poc_response"]
                old.setdefault("phases",set()).add(_phase_of(d))
            else:
                f["phases"]=set([_phase_of(d)])
                merged[k]=f
    return list(merged.values())

def _phase_of(d):
    s=str(d)
    for p in ["phase1","phase2","phase3","phase4"]:
        if p in s: return p
    return "?"

def _sorted_findings(findings):
    return sorted(
        findings,
        key=lambda f: (
            SEV_ORDER.get(f.get("severity"), 9),
            str(f.get("host", "")),
            int(f.get("port", 0) or 0),
            str(f.get("name", "")),
        ),
    )


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item)]
    return [str(value)]


def build_csv(findings):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(
        buffer,
        fieldnames=CSV_FIELDS,
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for finding in _sorted_findings(findings):
        writer.writerow({
            "key": finding.get("key", ""),
            "host": finding.get("host", ""),
            "port": finding.get("port", ""),
            "category": finding.get("category", ""),
            "name": finding.get("name", ""),
            "severity": finding.get("severity", ""),
            "status": finding.get("status", ""),
            "confidence": finding.get("confidence", ""),
            "capability": finding.get("capability", ""),
            "cvss": finding.get("cvss", 0),
            "source_action": finding.get("source_action", ""),
            "phases": ",".join(sorted(_as_list(finding.get("phases")))),
            "description": finding.get("description", ""),
            "remediation": finding.get("remediation", ""),
            "references": " | ".join(_as_list(finding.get("references"))),
            "evidence": json.dumps(
                finding.get("evidence") or {},
                sort_keys=True,
                separators=(",", ":"),
            ),
        })
    return buffer.getvalue()


def _sarif_rule_id(finding):
    raw = "/".join(
        part for part in (
            str(finding.get("category", "")).strip(),
            str(finding.get("name", "")).strip(),
        )
        if part
    )
    slug = re.sub(r"[^A-Za-z0-9._/-]+", "-", raw).strip("-/")
    return f"pentx/{slug or 'finding'}"


def build_sarif(findings, target=""):
    rules = {}
    results = []
    for finding in _sorted_findings(findings):
        rule_id = _sarif_rule_id(finding)
        severity = str(finding.get("severity", "Info"))
        if rule_id not in rules:
            rule = {
                "id": rule_id,
                "name": str(finding.get("name") or finding.get("category") or "Finding"),
                "shortDescription": {
                    "text": str(
                        finding.get("description")
                        or finding.get("name")
                        or "PentX finding"
                    )
                },
                "properties": {
                    "category": str(finding.get("category", "")),
                },
            }
            links = [
                item for item in _as_list(finding.get("references"))
                if item.startswith(("http://", "https://"))
            ]
            if links:
                rule["helpUri"] = links[0]
            rules[rule_id] = rule
        host = str(finding.get("host") or target or "target")
        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVEL.get(severity, "note"),
            "message": {
                "text": str(
                    finding.get("description")
                    or f"{finding.get('name', 'Finding')} on {host}:{finding.get('port', 0)}"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": host},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "severity": severity,
                "status": str(finding.get("status", "")),
                "confidence": finding.get("confidence", 0.0),
                "cvss": finding.get("cvss", 0),
                "category": str(finding.get("category", "")),
                "source_action": str(finding.get("source_action", "")),
                "port": int(finding.get("port", 0) or 0),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pentx",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "properties": {
                "target": str(target or ""),
                "generatedAt": datetime.now(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            },
        }],
    }


def severity_counts(findings):
    c={}
    for f in findings:
        c[f["severity"]]=c.get(f["severity"],0)+1
    return c

def status_counts(findings):
    c={}
    for f in findings:
        c[f["status"]]=c.get(f["status"],0)+1
    return c

def build_markdown(findings, target, out_dir):
    findings = sorted(findings, key=lambda f:(SEV_ORDER.get(f["severity"],9), f["host"]))
    md=[]
    md.append(f"# VAPT Technical Report — {target}")
    md.append(f"\n**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ")
    md.append(f"**Total findings:** {len(findings)}  ")
    sc=severity_counts(findings); st=status_counts(findings)
    md.append(f"**Severity:** {sc}  ")
    md.append(f"**Status:** {st}\n")

    md.append("## Executive Summary\n")
    md.append(f"- {sc.get('Critical',0)} Critical, {sc.get('High',0)} High, "
              f"{sc.get('Medium',0)} Medium, {sc.get('Low',0)} Low, {sc.get('Info',0)} Informational.")
    md.append(f"- {st.get('Confirmed',0)} Confirmed (verified with PoC), "
              f"{st.get('Potential',0)} Potential (needs manual confirmation).\n")

    md.append("## Findings by Severity\n")
    cur=None
    for f in findings:
        if f["severity"]!=cur:
            cur=f["severity"]
            md.append(f"\n### {cur}\n")
        md.append(f"#### [{f['status']}] {f['name']} — {f['host']}:{f['port']} ({f['category']})\n")
        md.append(f"- **Severity:** {f['severity']} (CVSS {f.get('cvss',0)})\n")
        md.append(f"- **Description:** {f.get('description','')}\n")
        if f.get('references'):
            md.append("- **References:** "+", ".join(f['references'])+"\n")
        md.append("- **Evidence:**\n```json\n"+json.dumps(f.get('evidence',{}),indent=2)+"\n```\n")
        if f.get('poc_request') or f.get('poc_response'):
            md.append(f"\n**Proof of Concept**\n")
            if f.get('poc_request'):
                md.append("Request:\n```http\n"+f['poc_request']+"\n```\n")
            if f.get('poc_response'):
                md.append("Response:\n```\n"+f['poc_response'][:4000]+"\n```\n")
        if f.get('remediation'):
            md.append(f"\n- **Remediation:** {f['remediation']}\n")
        md.append("\n---\n")
    return "\n".join(md)

def build_html(findings, target, out_dir, md_text):
    findings=sorted(findings,key=lambda f:(SEV_ORDER.get(f['severity'],9),f['host']))
    sc=severity_counts(findings); st=status_counts(findings)
    # detailed PoC cards
    poc_html=[]
    for f in findings:
        if not (f.get('poc_request') or f.get('poc_response')): continue
        poc_html.append(f"""
<div class="finding">
  <h3>[{f['status']}] {f['name']} <small>{f['host']}:{f['port']}</small></h3>
  <div class="sev {f['severity'].lower()}">{f['severity']} (CVSS {f.get('cvss',0)})</div>
  <p>{f.get('description','')}</p>
  {('<h4>Proof of Concept</h4><pre class="poc">'+ (f.get('poc_request','') or '') +'</pre>') if f.get('poc_request') else ''}
  {('<pre class="resp">'+ (f.get('poc_response','')[:4000] or '') +'</pre>') if f.get('poc_response') else ''}
  <p><b>Remediation:</b> {f.get('remediation','')}</p>
</div>""")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>VAPT Report — {target}</title>
<style>
 *{{box-sizing:border-box}}
 html{{-webkit-text-size-adjust:100%;scroll-behavior:smooth}}
 body{{font-family:Segoe UI,system-ui,-apple-system,Arial,sans-serif;margin:0 auto;padding:clamp(1rem,3vw,2rem);color:#222;max-width:1200px;line-height:1.6;background:#fff}}
 h1{{color:#1a237e;font-size:clamp(1.4rem,4vw,2rem);word-break:break-word}}
 h2{{font-size:clamp(1.15rem,3vw,1.5rem)}} h3{{font-size:clamp(1rem,2.5vw,1.2rem);word-break:break-word}}
 .summary{{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:.75rem}}
 .card{{padding:.6rem .9rem;border-radius:8px;background:#f5f5f5;text-align:center;min-height:44px;display:flex;flex-direction:column;justify-content:center;word-break:break-word}}
 .sev{{display:inline-block;padding:.25rem .6rem;border-radius:4px;color:#fff;font-weight:700;font-size:.85rem}}
 .critical{{background:#b71c1c}} .high{{background:#e65100}} .medium{{background:#f9a825;color:#222}} 
 .low{{background:#1976d2}} .info{{background:#607d8b}}
 .finding{{border:1px solid #ddd;border-radius:10px;padding:clamp(.75rem,2vw,1.25rem);margin:1rem 0;overflow:hidden}}
 .finding small{{word-break:break-all}}
 pre{{background:#1e1e1e;color:#d4d4d4;padding:1rem;overflow-x:auto;overflow-y:hidden;border-radius:8px;font-size:clamp(.75rem,1.8vw,.85rem);max-width:100%;white-space:pre-wrap;word-break:break-all;overflow-wrap:anywhere;-webkit-overflow-scrolling:touch}}
 pre.resp{{max-height:320px;overflow-y:auto}}
 table{{border-collapse:collapse;width:100%;display:block;overflow-x:auto;-webkit-overflow-scrolling:touch}} td,th{{border:1px solid #ccc;padding:.5rem;text-align:left;white-space:nowrap}}
 /* tablet */
 @media (max-width:1024px){{ body{{max-width:100%}} .summary{{grid-template-columns:repeat(3,1fr)}} }}
 @media (max-width:768px){{ .summary{{grid-template-columns:repeat(2,1fr)}} .finding{{border-radius:8px}} table{{font-size:.85rem}} }}
 @media (max-width:480px){{ .summary{{grid-template-columns:repeat(2,1fr);gap:.5rem}} .card{{padding:.5rem;font-size:.9rem}} .sev{{font-size:.8rem}} pre{{padding:.75rem}} }}
 @media (prefers-color-scheme: dark){{ body{{background:#121212;color:#e0e0e0}} .card{{background:#1e1e1e}} .finding{{border-color:#333;background:#1a1a1a}} pre[style*="background:#fff"]{{background:#1e1e1e !important;color:#e0e0e0 !important}} }}
</style></head><body>
<h1>VAPT Report — {target}</h1>
<p><b>Generated:</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>
<div class="summary">
  <div class="card">Total: <b>{len(findings)}</b></div>
  <div class="card critical">Critical: <b>{sc.get('Critical',0)}</b></div>
  <div class="card high">High: <b>{sc.get('High',0)}</b></div>
  <div class="card medium">Medium: <b>{sc.get('Medium',0)}</b></div>
  <div class="card low">Low: <b>{sc.get('Low',0)}</b></div>
  <div class="card info">Info: <b>{sc.get('Info',0)}</b></div>
</div>
<p><b>Confirmed (verified PoC):</b> {st.get('Confirmed',0)} |
   <b>Potential:</b> {st.get('Potential',0)}</p>
<h2>Detailed Findings & Proof-of-Concept</h2>
{''.join(poc_html) if poc_html else '<p>No PoC captured.</p>'}
<hr><h2>Full Technical Report (Markdown)</h2>
<pre class="md-embed" style="background:#fff;color:#222;white-space:pre-wrap;word-break:break-word;max-width:100%;overflow-x:auto">{md_text}</pre>
</body></html>"""

def build_exec_summary(findings, target):
    sc=severity_counts(findings)
    lines=[]
    lines.append(f"# VAPT Executive Summary — {target}\n")
    lines.append(f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d')}\n")
    lines.append("\n## Risk Posture\n")
    lines.append(f"- Critical: {sc.get('Critical',0)} | High: {sc.get('High',0)} | "
                 f"Medium: {sc.get('Medium',0)} | Low: {sc.get('Low',0)} | Info: {sc.get('Info',0)}\n")
    lines.append("\n## Key Risks\n")
    top=sorted(findings,key=lambda f:SEV_ORDER.get(f['severity'],9))[:5]
    for f in top:
        lines.append(f"- **{f['severity']}** — {f['name']} on {f['host']}:{f['port']}: "
                     f"{f.get('description','')[:120]}\n")
    lines.append("\n## Recommended Actions\n")
    lines.append("1. Immediately remediate all Critical/High confirmed findings.\n")
    lines.append("2. Validate Potential findings manually.\n")
    lines.append("3. Implement security headers, input validation, and egress filtering.\n")
    return "".join(lines)

def run(out_dir="output", target=""):
    out=Path(out_dir)
    dirs=sorted(glob.glob(str(out/"*")), key=os.path.getmtime)
    # only load phase* dirs
    phase_dirs=[d for d in dirs if Path(d).name.startswith("phase")]
    findings=load_all(phase_dirs)
    if not findings:
        print("[!] No findings found; generating an empty mission report.")
    # write full poc files
    poc_dir=out/"poc-full"; poc_dir.mkdir(parents=True,exist_ok=True)
    for f in findings:
        if f.get('poc_request') or f.get('poc_response'):
            # sanitize filename: replace characters unsafe for paths
            safe_name = re.sub(r'[\\/:*?""<>.|]+', '_', f['name']).strip('_')
            fn = poc_dir / f"poc-{f['host']}-{f['port']}-{safe_name}.txt"
            fn.write_text(f"=== {f['name']} [{f['status']}] ===\n"
                          f"Host: {f['host']}:{f['port']}\nSeverity: {f['severity']}\n\n"
                          f"--- REQUEST ---\n{f.get('poc_request','')}\n\n"
                          f"--- RESPONSE ---\n{f.get('poc_response','')[:5000]}\n")

    tgt = target or (findings[0]["host"] if findings else "target")
    md=build_markdown(findings, target=tgt, out_dir=out)
    md = md.replace("— ", f"— {tgt} ")
    html=build_html(findings, tgt, out, md)
    Path(out/"report.md").write_text(md)
    Path(out/"report.html").write_text(html)
    Path(out/"exec-summary.md").write_text(build_exec_summary(findings, tgt))
    Path(out/"findings-merged.json").write_text(json.dumps(
        [{**f, "phases":list(f.get("phases",[]))} for f in findings], indent=2))
    Path(out/"findings.csv").write_text(build_csv(findings))
    Path(out/"findings.sarif").write_text(
        json.dumps(build_sarif(findings, tgt), indent=2)
    )
    print(f"[Phase 5] Report generated: {out/'report.html'}, {out/'report.md'}, {out/'exec-summary.md'}")
    print(f"           Exports: {out/'findings.csv'}, {out/'findings.sarif'}")
    print(f"           Total findings: {len(findings)}  (Confirmed: {status_counts(findings).get('Confirmed',0)})")

if __name__=="__main__":
    run(sys.argv[1] if len(sys.argv)>1 else "output")
