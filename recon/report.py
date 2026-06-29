"""
Report generation: JSON (machine-readable) and HTML (human-readable, styled).
"""
import json
from datetime import datetime
from html import escape


def generate_json(results: dict, filepath: str):
    with open(filepath, "w") as f:
        json.dump(results, f, indent=2)


def _host_section_html(host: dict) -> str:
    rows = ""
    for svc in host.get("services", []):
        banner = escape(svc["banner"]) if svc.get("banner") else '<span class="muted">no banner</span>'
        rows += (
            f'<tr><td>{svc["port"]}</td><td>{escape(svc["service"])}</td>'
            f"<td>{banner}</td></tr>"
        )
    if not rows:
        rows = '<tr><td colspan="3" class="muted">No open ports found</td></tr>'

    return f"""
    <div class="host-card">
        <h2>{escape(host['ip'])}</h2>
        <p class="os-guess">OS guess: {escape(host.get('os_guess', 'Unknown'))}</p>
        <table>
            <thead><tr><th>Port</th><th>Service</th><th>Banner</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
    </div>"""


def generate_html(results: dict, filepath: str):
    hosts_html = "".join(_host_section_html(h) for h in results.get("hosts", []))
    timestamp = results.get("scan_time", datetime.now().isoformat(timespec="seconds"))
    target = escape(results.get("target", ""))

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Network Recon Report - {target}</title>
<style>
    body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; background:#0f1117; color:#e6e6e6; margin:0; padding:2rem; }}
    h1 {{ font-size:1.6rem; }}
    .meta {{ color:#9aa0a6; margin-bottom:2rem; }}
    .host-card {{ background:#1a1d27; border:1px solid #2a2e3a; border-radius:10px; padding:1.2rem 1.5rem; margin-bottom:1.2rem; }}
    .host-card h2 {{ margin:0 0 0.3rem 0; color:#7dd3fc; font-size:1.2rem; }}
    .os-guess {{ color:#9aa0a6; font-size:0.9rem; margin-top:0; }}
    table {{ width:100%; border-collapse:collapse; margin-top:0.8rem; }}
    th, td {{ text-align:left; padding:0.5rem 0.6rem; border-bottom:1px solid #2a2e3a; font-size:0.9rem; }}
    th {{ color:#9aa0a6; font-weight:600; }}
    .muted {{ color:#5a5f6b; font-style:italic; }}
    .disclaimer {{ margin-top:2rem; padding:1rem; border-left:3px solid #f59e0b; background:#1a1d27; font-size:0.85rem; color:#cbd5e1; }}
</style>
</head>
<body>
    <h1>Network Reconnaissance Report</h1>
    <p class="meta">Target: {target} &nbsp;|&nbsp; Generated: {escape(timestamp)} &nbsp;|&nbsp; Hosts found: {len(results.get('hosts', []))}</p>
    {hosts_html if hosts_html else '<p class="muted">No live hosts found.</p>'}
    <div class="disclaimer">
        OS guesses are heuristic (based on TTL and open-port patterns), not certain identification.
        This report should only be generated for systems you own or are explicitly authorized to test.
    </div>
</body>
</html>"""

    with open(filepath, "w") as f:
        f.write(html)
