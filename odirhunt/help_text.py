from __future__ import annotations

from .colour_engine import C, clr, strip_ansi

# ═══════════════════════════════════════════════════════════════════════════
#   HELP
# ═══════════════════════════════════════════════════════════════════════════


def show_help():
    print()
    print(clr("╔" + "═" * 64 + "╗", C.CYAN))
    _hrow = lambda t: (
        print(clr("║", C.CYAN) +
              clr(f"  {t:<62}", C.BOLD + C.WHITE) +
              clr("║", C.CYAN)))
    _hr = lambda: print(clr("╠" + "═" * 64 + "╣", C.CYAN))
    _sep = lambda: print(clr("║" + " " * 64 + "║", C.CYAN))

    _hr()
    _hrow("  ODirHunt — Help & Usage Reference")
    _hr()
    _sep()

    sections = [
        ("MODES", [
            "[1] Quick Crawl      Fast scan — depth=1, 200 pages",
            "[2] Full Crawl       Deep scan with all features enabled",
            "[3] Sitemap Scan     Parse sitemap.xml + crawl discovered URLs",
            "[4] Robots Inspect   Fetch, parse & display robots.txt",
            "[5] JS Endpoint Hunt Extract API endpoints from JavaScript files",
            "[6] WAF Detector     Probe for WAF/CDN presence & fingerprint",
            "[7] SSL Inspector    Analyze TLS certificate & cipher info",
            "[8] DNS Recon        Resolve A/AAAA/MX/NS/TXT/CNAME records",
            "[9] Last Report      View last crawl findings & stats",
            "[E] Export           Save as JSON / JSONL / CSV / TXT / HTML",
            "[S] Settings         Configure target, threads, filters, output",
        ]),
        ("STATUS COLORS", [
            clr("2xx  ", C.GREEN)   + "Success — page accessible",
            clr("3xx  ", C.YELLOW)  + "Redirect — follow chain",
            clr("403  ", C.ORANGE)  + "Forbidden — path exists but protected",
            clr("404  ", C.DIM)     + "Not found",
            clr("4xx  ", C.YELLOW)  + "Client error",
            clr("5xx  ", C.RED)     + "Server error — potential info leak",
        ]),
        ("OUTPUT FILES", [
            "odirhunt_<host>_<ts>.jsonl   Full findings (JSON lines)",
            "odirhunt_<host>_<ts>.csv     Spreadsheet export",
            "odirhunt_<host>_<ts>.txt     Plain URL list with status",
            "odirhunt_<host>_<ts>.html    Interactive HTML report",
            "odirhunt_<host>_<ts>.json    Complete session dump",
        ]),
        ("CLI USAGE", [
            "python3 ODirHunt.py -t <target>",
            "  --depth N      Max crawl depth      (default: 2)",
            "  --threads N    Worker threads        (default: 20)",
            "  --max-pages N  URL limit             (default: 2000)",
            "  --delay F      Per-request delay (s) (default: 0)",
            "  --output DIR   Output directory",
            "  --no-tls       Skip TLS verification",
            "  --js-hunt      Enable JS endpoint extraction",
            "  --waf          Enable WAF detection",
            "  --quiet        Suppress per-URL output",
        ]),
        ("DEPENDENCIES", [
            "pip install requests beautifulsoup4",
            "Optional: pip install tqdm colorama",
        ]),
    ]

    for title, lines in sections:
        hline = "  ┌─ " + title
        raw_hline = strip_ansi(hline)
        pad = 64 - len(raw_hline)
        print(clr("║", C.CYAN) + clr(hline, C.YELLOW) +
              " " * max(pad, 0) + clr("║", C.CYAN))
        for line in lines:
            raw  = strip_ansi(line)
            rp   = "  │  " + raw
            pad2 = 64 - len(rp)
            print(clr("║", C.CYAN) + "  │  " + line +
                  " " * max(pad2, 0) + clr("║", C.CYAN))
        _sep()

    print(clr("╚" + "═" * 64 + "╝", C.CYAN))
    print()
