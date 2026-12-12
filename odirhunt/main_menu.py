from __future__ import annotations

import sys

from . import session_state as state
from .banner import banner
from .colour_engine import C, clr
from .crawl_modules import module_full_crawl, module_quick_crawl, module_sitemap_scan
from .help_text import show_help
from .optional_deps import HAVE_BS4, HAVE_REQUESTS
from .print_helpers import clear, err, now_str, pause
from .recon_modules import (
    module_dns_recon, module_js_hunt, module_robots_inspect, module_ssl_inspect,
    module_waf_detect,
)
from .report_modules import module_export, module_last_report, module_settings
from .sandbox import module_sandbox

# ═══════════════════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════════════════


def main_menu():
    while True:
        clear()
        banner()
        print(clr("  " + now_str(), C.DIM))

        cfg    = state.CFG
        rq_c   = C.GREEN if HAVE_REQUESTS else C.RED
        bs_c   = C.GREEN if HAVE_BS4      else C.RED
        print("  " + clr("requests:", C.DIM) + " " +
              clr("OK" if HAVE_REQUESTS else "MISSING", rq_c) +
              "   " + clr("beautifulsoup4:", C.DIM) + " " +
              clr("OK" if HAVE_BS4 else "MISSING", bs_c))
        if cfg.target:
            print("  " + clr("Target : ", C.DIM) +
                  clr(cfg.target[:58], C.YELLOW))
        if cfg.proxy:
            print("  " + clr("Proxy  : ", C.DIM) + clr(cfg.proxy, C.DIM))
        print()

        items = [
            ("1", "Quick Crawl      ", "Rapid surface scan  depth=1, 200 pages",  C.GREEN),
            ("2", "Full Crawl       ", "Deep recon scan with all features",        C.CYAN),
            ("3", "Sitemap Scan     ", "Parse sitemap.xml + crawl URLs",           C.YELLOW),
            ("4", "Robots Inspect   ", "Fetch & analyze robots.txt",               C.MAGENTA),
            ("5", "JS Endpoint Hunt ", "Extract API endpoints from .js files",     C.TEAL),
            ("6", "WAF Detector     ", "Probe & fingerprint WAF / CDN",            C.PURPLE),
            ("7", "SSL Inspector    ", "Analyze TLS certificate & ciphers",        C.BLUE),
            ("8", "DNS Recon        ", "Resolve A/AAAA/PTR records",               C.LIME),
            ("9", "Last Report      ", "View last crawl findings & stats",         C.ORANGE),
            ("A", "Offline Sandbox  ", "Self-test helpers (no network)",          C.CYAN),
            ("E", "Export           ", "Save results in multiple formats",         C.BLUE),
            ("S", "Settings         ", "Target, threads, filters, features",       C.DIM + C.WHITE),
        ]
        for num, name, desc, c in items:
            print("  " + clr(f"[{num}]", c) + "  " +
                  clr(name, C.WHITE) + " " +
                  clr("─ " + desc, C.DIM))
        print()
        print(clr("  [H]", C.YELLOW) + "  " + clr("Help             ", C.WHITE) +
              clr("─ Modes, status codes, output formats", C.DIM))
        print(clr("  [0]", C.RED)    + "  " + clr("Exit", C.WHITE))
        print()
        print(clr("─" * 66, C.CYAN))

        choice = ""
        try:
            choice = input(clr("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            print(clr("\n\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)

        dispatch = {
            "0": lambda: (print(clr("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN)), sys.exit(0)),
            "H": lambda: (clear(), banner(), show_help(), pause()),
            "1": lambda: (module_quick_crawl(),    pause()),
            "2": lambda: (module_full_crawl(),     pause()),
            "3": lambda: (module_sitemap_scan(),   pause()),
            "4": lambda: (module_robots_inspect(), pause()),
            "5": lambda: (module_js_hunt(),        pause()),
            "6": lambda: (module_waf_detect(),     pause()),
            "7": lambda: (module_ssl_inspect(),    pause()),
            "8": lambda: (module_dns_recon(),      pause()),
            "9": lambda: (module_last_report(),    pause()),
            "A": lambda: (module_sandbox(),        pause()),
            "E": lambda: (module_export(),         pause()),
            "S": lambda: (module_settings(),       pause()),
        }
        action = dispatch.get(choice)
        if action:
            action()
        else:
            err("Invalid option — press H for help.")
            pause()
