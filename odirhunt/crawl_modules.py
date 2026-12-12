from __future__ import annotations

from typing import List

from . import session_state as state
from .banner import banner
from .colour_engine import C, clr
from .crawl_runner import _run_crawl
from .optional_deps import HAVE_REQUESTS
from .print_helpers import clear, err, nfo, ok, print_header, row, safe_print, section
from .prompt_helpers import _prompt, _prompt_bool
from .session_factory import _make_session
from .sitemap import discover_sitemaps, fetch_sitemap_urls
from .url_utils import normalize_target, same_origin
from .user_agents import pick_ua

# ═══════════════════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES — crawl
# ═══════════════════════════════════════════════════════════════════════════


def module_quick_crawl():
    clear(); banner()
    print_header("Quick Crawl — Rapid Surface Scan")
    print()
    _run_crawl(quick=True)


def module_full_crawl():
    clear(); banner()
    print_header("Full Crawl — Deep Recon Scan")
    print()
    cfg        = state.CFG
    new_target = _prompt("Target URL", cfg.target or "")
    if new_target:
        cfg.target = normalize_target(new_target)
    _run_crawl()


def module_sitemap_scan():
    clear(); banner()
    print_header("Sitemap Scanner")
    print()

    if not HAVE_REQUESTS:
        err("requests not installed.")
        return

    cfg    = state.CFG
    target = _prompt("Target URL", cfg.target or "")
    if not target:
        err("No target.")
        return
    target = normalize_target(target)

    nfo(f"Scanning sitemaps for {target}")
    session  = _make_session(cfg)
    ua       = pick_ua(cfg.fixed_ua, cfg.rotate_ua)
    sitemaps = discover_sitemaps(
        target, session, ua, cfg.verify_tls, cfg.timeout)

    all_urls: List[str] = []
    for sm in sitemaps:
        urls = fetch_sitemap_urls(
            sm, session, ua, cfg.verify_tls, cfg.timeout)
        same = [u for u in urls if same_origin(u, target)]
        print()
        nfo(f"Sitemap: {sm}")
        row("  Total URLs",    len(urls))
        row("  Same-origin",   len(same))
        for u in same[:15]:
            safe_print("  " + clr("│", C.YELLOW) + "  " +
                       clr(u[:72], C.DIM + C.WHITE))
        if len(same) > 15:
            nfo(f"  … {len(same)-15} more")
        all_urls.extend(same)

    print()
    ok(f"Total same-origin URLs discovered: {len(all_urls)}")
    if all_urls and _prompt_bool("Crawl these URLs now?"):
        cfg.target = target
        _run_crawl(seeds_override=all_urls[:cfg.max_pages])
