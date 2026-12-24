import json
from html import escape
from pathlib import Path
def write_json(report: dict, destination: Path) -> Path:
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    return destination
def write_html(report: dict, destination: Path) -> Path:
    destination.parent.mkdir(parents=True,exist_ok=True)
    rows=[]
    for f in report["findings"]:
        rows.append("<tr>"+"".join(f"<td>{escape(str(f.get(k) or ''))}</td>" for k in ("severity","rule_id","title","path","line","recommendation"))+"</tr>")
    html="""<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>CyberGuard Report</title><style>body{font:15px system-ui;max-width:1100px;margin:40px auto;padding:0 18px;background:#101521;color:#e8edf5}h1{color:#69b7ff}table{border-collapse:collapse;width:100%;background:#182233}th,td{padding:10px;border:1px solid #34445b;text-align:left;vertical-align:top}th{background:#22344b}code{color:#9dd6ff}</style><h1>CYBERGUARD CLI — Audit Report</h1><p>Target: <code>"""+escape(report["target"])+"</code></p><p>Generated: "+escape(report["generated_at"])+"</p><p>Findings: "+str(report["total_findings"])+"</p><table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Path</th><th>Line</th><th>Recommendation</th></tr></thead><tbody>"+"".join(rows)+"</tbody></table><p>Local static review only. Findings require human verification.</p></html>"
    destination.write_text(html,encoding="utf-8")
    return destination
