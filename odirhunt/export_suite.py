from __future__ import annotations

import csv
import json
import os
from dataclasses import asdict
from typing import Dict, List

from .colour_engine import C, clr
from .config import ODirHuntConfig
from .finding_model import Finding, status_color
from .identity_constants import TOOL_NAME, VERSION, WEBSITE
from .print_helpers import human_size, nfo, now_str, row, safe_print, section, ts_compact

# ═══════════════════════════════════════════════════════════════════════════
#   EXPORT SUITE
# ═══════════════════════════════════════════════════════════════════════════


def _html_report(findings: List[Finding],
                 summary: Dict,
                 cfg: ODirHuntConfig,
                 elapsed: float) -> str:
    """Generate a standalone interactive HTML report."""
    rows = ""
    for f in findings:
        sc  = "#28a745" if f.status and 200 <= f.status < 300 else \
              "#ffc107" if f.status and 300 <= f.status < 400 else \
              "#fd7e14" if f.status == 403 else \
              "#dc3545" if f.status and (f.status >= 500 or f.status is None) else \
              "#6c757d"
        tech_str  = ", ".join(f.tech or [])
        forms_str = ", ".join(f.forms or [])
        waf_str   = f.waf or ""
        rows += (
            f'<tr>'
            f'<td><span style="color:{sc};font-weight:bold">{f.status or "-"}</span></td>'
            f'<td class="url"><a href="{f.url}" target="_blank">{f.url[:80]}</a></td>'
            f'<td>{f.title or ""}</td>'
            f'<td>{(f.content_type or "").split(";")[0]}</td>'
            f'<td>{human_size(f.size) if f.size else ""}</td>'
            f'<td>{f.response_ms or ""}ms</td>'
            f'<td>{tech_str}</td>'
            f'<td>{forms_str}</td>'
            f'<td style="color:#8b5cf6">{waf_str}</td>'
            f'<td>{f.timestamp}</td>'
            f'</tr>\n'
        )
    tech_badges = "".join(
        f'<span class="badge">{t}</span>'
        for t in summary.get("tech_seen", [])
    )
    waf_badge = ""
    if summary.get("waf_detected"):
        waf_badge = f'<span class="badge waf">🛡 WAF: {summary["waf_detected"]}</span>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ODirHunt Report — {cfg.target}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0d1117;color:#e6edf3;font-size:13px}}
  header{{background:linear-gradient(135deg,#161b22,#1f2937);padding:24px 32px;border-bottom:1px solid #30363d}}
  h1{{font-size:24px;color:#58a6ff;margin-bottom:4px}}
  .sub{{color:#8b949e;font-size:13px}}
  .stats{{display:flex;gap:16px;padding:16px 32px;background:#161b22;border-bottom:1px solid #30363d;flex-wrap:wrap}}
  .stat{{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 18px;text-align:center}}
  .stat-n{{font-size:22px;font-weight:700;color:#58a6ff}}
  .stat-l{{font-size:11px;color:#8b949e;margin-top:2px}}
  .badge{{display:inline-block;background:#1f3a5f;color:#79c0ff;border-radius:12px;padding:2px 10px;margin:2px;font-size:11px}}
  .badge.waf{{background:#3b1f5e;color:#c084fc}}
  .tech-row{{padding:12px 32px;background:#161b22;border-bottom:1px solid #21262d}}
  .controls{{padding:12px 32px;background:#161b22;border-bottom:1px solid #21262d;display:flex;gap:8px;align-items:center}}
  input[type=text]{{background:#0d1117;border:1px solid #30363d;color:#e6edf3;padding:6px 10px;border-radius:6px;flex:1;max-width:350px;font-size:13px}}
  select{{background:#0d1117;border:1px solid #30363d;color:#e6edf3;padding:6px 10px;border-radius:6px;font-size:13px}}
  table{{width:100%;border-collapse:collapse}}
  thead tr{{background:#161b22;position:sticky;top:0;z-index:10}}
  th{{padding:10px 12px;text-align:left;color:#8b949e;border-bottom:1px solid #21262d;font-weight:600;cursor:pointer;user-select:none;white-space:nowrap}}
  th:hover{{color:#58a6ff}}
  td{{padding:8px 12px;border-bottom:1px solid #21262d;vertical-align:top;word-break:break-word}}
  tr:hover td{{background:#161b22}}
  .url a{{color:#58a6ff;text-decoration:none;font-size:12px}}
  .url a:hover{{text-decoration:underline}}
  .hidden{{display:none}}
  #count{{color:#8b949e;font-size:12px;margin-left:auto}}
  footer{{padding:16px 32px;color:#8b949e;font-size:11px;border-top:1px solid #30363d;text-align:center}}
</style>
</head>
<body>
<header>
  <h1>🦉 ODirHunt Report</h1>
  <div class="sub">
    Target: <strong style="color:#e6edf3">{cfg.target}</strong> &nbsp;|&nbsp;
    {now_str()} &nbsp;|&nbsp; Elapsed: {elapsed:.1f}s &nbsp;|&nbsp;
    Version: {VERSION}
  </div>
</header>
<div class="stats">
  <div class="stat"><div class="stat-n">{summary.get('visited',0)}</div><div class="stat-l">Visited</div></div>
  <div class="stat"><div class="stat-n">{summary.get('found',0)}</div><div class="stat-l">Found</div></div>
  <div class="stat"><div class="stat-n">{summary.get('errors',0)}</div><div class="stat-l">Errors</div></div>
  <div class="stat"><div class="stat-n">{len(findings)}</div><div class="stat-l">In Report</div></div>
  {"".join(f'<div class="stat"><div class="stat-n" style="color:#{"28a745" if k.startswith("2") else "ffc107" if k.startswith("3") else "fd7e14" if k=="403" else "dc3545"}">{v}</div><div class="stat-l">HTTP {k}</div></div>' for k,v in sorted(summary.get("stats_codes",{}).items()))}
</div>
<div class="tech-row">{tech_badges}{waf_badge}</div>
<div class="controls">
  <input type="text" id="filter" placeholder="Filter by URL, title, tech…" oninput="filterRows()">
  <select id="statusFilter" onchange="filterRows()">
    <option value="">All Status</option>
    <option value="2">2xx</option>
    <option value="3">3xx</option>
    <option value="403">403</option>
    <option value="4">4xx</option>
    <option value="5">5xx</option>
  </select>
  <span id="count"></span>
</div>
<table id="main">
  <thead>
    <tr>
      <th onclick="sortTable(0)">Status ↕</th>
      <th onclick="sortTable(1)">URL ↕</th>
      <th onclick="sortTable(2)">Title ↕</th>
      <th onclick="sortTable(3)">Type ↕</th>
      <th onclick="sortTable(4)">Size ↕</th>
      <th onclick="sortTable(5)">Ms ↕</th>
      <th onclick="sortTable(6)">Tech ↕</th>
      <th onclick="sortTable(7)">Forms ↕</th>
      <th onclick="sortTable(8)">WAF ↕</th>
      <th onclick="sortTable(9)">Time ↕</th>
    </tr>
  </thead>
  <tbody id="tbody">
{rows}
  </tbody>
</table>
<footer>Generated by ODirHunt {VERSION} — {WEBSITE} — Authorized Security Testing Only</footer>
<script>
function filterRows(){{
  var f=document.getElementById('filter').value.toLowerCase();
  var sf=document.getElementById('statusFilter').value;
  var rows=document.querySelectorAll('#tbody tr');
  var vis=0;
  rows.forEach(function(r){{
    var txt=r.innerText.toLowerCase();
    var st=r.cells[0].innerText.trim();
    var matchF=!f||txt.includes(f);
    var matchS=!sf||(sf==='403'?st==='403':st.startsWith(sf));
    if(matchF&&matchS){{r.classList.remove('hidden');vis++;}}
    else r.classList.add('hidden');
  }});
  document.getElementById('count').innerText=vis+' rows';
}}
var sortDir={{}};
function sortTable(col){{
  var tbody=document.getElementById('tbody');
  var rows=Array.from(tbody.rows);
  sortDir[col]=!sortDir[col];
  rows.sort(function(a,b){{
    var av=a.cells[col]?a.cells[col].innerText:'';
    var bv=b.cells[col]?b.cells[col].innerText:'';
    return sortDir[col]?av.localeCompare(bv,undefined,{{numeric:true}}):bv.localeCompare(av,undefined,{{numeric:true}});
  }});
  rows.forEach(function(r){{tbody.appendChild(r);}});
}}
filterRows();
</script>
</body>
</html>"""


def _save_findings(findings: List[Finding],
                   summary: Dict,
                   cfg: ODirHuntConfig,
                   elapsed: float,
                   label: str = "") -> Dict[str, str]:
    os.makedirs(cfg.output_dir, exist_ok=True)
    ts    = ts_compact()
    base  = f"odirhunt_{label}_{ts}" if label else f"odirhunt_{ts}"
    paths: Dict[str, str] = {}

    # JSONL
    if cfg.save_jsonl:
        p = os.path.join(cfg.output_dir, base + ".jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            for fi in findings:
                fh.write(json.dumps(asdict(fi), ensure_ascii=False) + "\n")
        paths["jsonl"] = p

    # CSV
    if cfg.save_csv and findings:
        p = os.path.join(cfg.output_dir, base + ".csv")
        fieldnames = list(asdict(findings[0]).keys())
        with open(p, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fieldnames)
            w.writeheader()
            for fi in findings:
                d = asdict(fi)
                d["redirects"]      = " | ".join(d.get("redirects") or [])
                d["forms"]          = " | ".join(d.get("forms") or [])
                d["tech"]           = " | ".join(d.get("tech") or [])
                d["sec_missing"]    = " | ".join(d.get("sec_missing") or [])
                d["sec_weaknesses"] = " | ".join(d.get("sec_weaknesses") or [])
                d["js_endpoints"]   = " | ".join(d.get("js_endpoints") or [])
                w.writerow(d)
        paths["csv"] = p

    # TXT
    if cfg.save_txt:
        p = os.path.join(cfg.output_dir, base + ".txt")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(f"# ODirHunt {VERSION} — {now_str()}\n")
            fh.write(f"# Target: {cfg.target}\n")
            fh.write(f"# Elapsed: {elapsed:.1f}s\n\n")
            for fi in findings:
                line = f"[{fi.status or '-'}]"
                if fi.title:
                    line += f" [{fi.title[:60]}]"
                line += f" {fi.url}"
                fh.write(line + "\n")
        paths["txt"] = p

    # Full JSON session dump
    if cfg.save_json:
        p = os.path.join(cfg.output_dir, base + ".json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({
                "meta": {
                    "tool":     TOOL_NAME,
                    "version":  VERSION,
                    "target":   cfg.target,
                    "elapsed_s": round(elapsed, 2),
                    "timestamp": now_str(),
                },
                "summary":  summary,
                "findings": [asdict(f) for f in findings],
            }, fh, indent=2, ensure_ascii=False)
        paths["json"] = p

    # HTML Report
    if cfg.save_html:
        p = os.path.join(cfg.output_dir, base + ".html")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(_html_report(findings, summary, cfg, elapsed))
        paths["html"] = p

    return paths


def _print_summary(summary: Dict, elapsed: float, cfg: ODirHuntConfig):
    print()
    print(clr("  ══════════════ CRAWL COMPLETE ══════════════", C.CYAN + C.BOLD))

    section("Statistics")
    row("Target",       cfg.target[:55])
    row("Visited",      summary.get("visited", 0))
    row("Found",        summary.get("found", 0),   val_color=C.GREEN)
    row("Errors",       summary.get("errors", 0),  val_color=C.RED if summary.get("errors") else C.DIM)
    row("Duration",     f"{elapsed:.2f}s")
    rate = summary.get("visited", 0) / max(elapsed, 1)
    row("Rate",         f"{rate:.1f} URL/s")

    codes = summary.get("stats_codes", {})
    if codes:
        section("By HTTP Status Code")
        for code, cnt in sorted(codes.items(),
                                 key=lambda x: -x[1]):
            cc = status_color(int(code) if str(code).isdigit() else None)
            row(f"  HTTP {code}", cnt, val_color=cc)

    tech = summary.get("tech_seen", [])
    if tech:
        section("Technologies Detected")
        safe_print("  " + clr("│", C.YELLOW) + "  " +
                   clr(", ".join(tech[:30]), C.BLUE))

    waf = summary.get("waf_detected")
    if waf:
        section("WAF / CDN Detected")
        safe_print("  " + clr("│", C.YELLOW) + "  " +
                   clr(f"🛡  {waf}", C.PURPLE + C.BOLD))

    robots_disallow = summary.get("robots_disallow", [])
    if robots_disallow:
        section(f"robots.txt Disallow Paths ({len(robots_disallow)})")
        for p in robots_disallow[:15]:
            safe_print("  " + clr("│", C.YELLOW) + "  " +
                       clr(p, C.ORANGE))

    js_eps = summary.get("js_endpoints", [])
    if js_eps:
        section(f"JS Endpoints Discovered ({len(js_eps)})")
        for ep in js_eps[:10]:
            safe_print("  " + clr("│", C.YELLOW) + "  " +
                       clr(ep[:70], C.TEAL))
        if len(js_eps) > 10:
            nfo(f"  … {len(js_eps)-10} more — see full report")
