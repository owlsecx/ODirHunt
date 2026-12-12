from __future__ import annotations

import time
from dataclasses import asdict
from typing import Dict, List, Optional
from urllib.parse import urlparse

from . import session_state as state
from .colour_engine import C, clr
from .crawler import Crawler
from .export_suite import _print_summary, _save_findings
from .optional_deps import HAVE_BS4, HAVE_REQUESTS
from .print_helpers import err, nfo, now_str, ok, row, section, warn
from .prompt_helpers import _prompt
from .recon_guards import _url_blocked
from .session_factory import _make_session
from .sitemap import discover_sitemaps, fetch_sitemap_urls
from .url_utils import normalize_target, same_origin
from .user_agents import pick_ua

# ═══════════════════════════════════════════════════════════════════════════
#   CRAWL RUNNER (shared)
# ═══════════════════════════════════════════════════════════════════════════


def _run_crawl(seeds_override: Optional[List[str]] = None,
               quick: bool = False):
    if not HAVE_REQUESTS:
        err("requests not installed — run: pip install requests")
        return
    if not HAVE_BS4:
        warn("beautifulsoup4 not installed — pip install beautifulsoup4")
        warn("Falling back to regex-based link extraction.")

    cfg = state.CFG
    if not cfg.target:
        cfg.target = _prompt("Target URL (e.g. https://example.com)")
    if not cfg.target:
        err("No target provided.")
        return
    cfg.target = normalize_target(cfg.target)
    if _url_blocked(cfg.target, cfg.allow_private):
        err("Target resolves to private/link-local/metadata host.")
        err("Refusing crawl (SSRF guard). Re-run with --allow-private if intentional.")
        return
    if not cfg.target:
        err("Invalid target URL.")
        return

    if quick:
        cfg.max_depth    = 1
        cfg.max_pages    = 200
        cfg.threads      = 10
        cfg.use_sitemap  = False
        cfg.js_hunt_flag = False

    section("Crawl Configuration")
    row("Target",         cfg.target)
    row("Threads",        cfg.threads)
    row("Depth",          cfg.max_depth)
    row("Max pages",      cfg.max_pages)
    row("Delay/Jitter",   f"{cfg.delay}s / {cfg.jitter}s")
    row("Sitemap",        cfg.use_sitemap)
    row("Robots",         cfg.respect_robots)
    row("TLS verify",     cfg.verify_tls)
    row("JS hunt",        cfg.js_hunt_flag)
    row("WAF detect",     cfg.detect_waf_flag)
    row("Proxy",          cfg.proxy or "none")
    print()

    seeds: List[str] = seeds_override or [cfg.target]

    # Sitemap seed discovery
    if cfg.use_sitemap:
        nfo("Discovering sitemaps…")
        tmp_sess = _make_session(cfg)
        ua_tmp   = pick_ua(cfg.fixed_ua, cfg.rotate_ua)
        sitemaps = discover_sitemaps(
            cfg.target, tmp_sess, ua_tmp, cfg.verify_tls, cfg.timeout)
        sm_urls: List[str] = []
        for sm in sitemaps:
            urls = fetch_sitemap_urls(
                sm, tmp_sess, ua_tmp, cfg.verify_tls, cfg.timeout)
            sm_urls.extend(u for u in urls if same_origin(u, cfg.target))
        if sm_urls:
            nfo(f"Sitemap: {len(sm_urls)} URLs found — added to seed queue")
            seeds = list(dict.fromkeys(seeds + sm_urls))
        else:
            nfo("Sitemap: no URLs found")

    nfo(f"Seeds: {len(seeds)}  |  starting {cfg.threads} worker threads…")
    print(clr("─" * 66, C.CYAN))
    print()

    crawler = Crawler(cfg)
    t0      = time.time()

    try:
        summary = crawler.run(seeds)
    except KeyboardInterrupt:
        crawler.stop()
        warn("Crawl interrupted by user.")
        summary = crawler._summary()

    elapsed = time.time() - t0
    _print_summary(summary, elapsed, cfg)

    paths: Dict[str, str] = {}
    if crawler.findings:
        label = (urlparse(cfg.target).netloc
                 .replace(".", "_").replace(":", "_"))
        paths = _save_findings(
            crawler.findings, summary, cfg, elapsed, label)
        print()
        section("Output Files")
        for fmt, p in paths.items():
            ok(f"{fmt.upper():8} → {p}")

    state.LAST_RESULTS = {
        "target":    cfg.target,
        "summary":   summary,
        "elapsed_s": round(elapsed, 2),
        "findings":  [asdict(f) for f in crawler.findings],
        "paths":     paths,
        "timestamp": now_str(),
    }
