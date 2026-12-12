from __future__ import annotations

import argparse
from typing import List

from . import session_state as state
from .banner import banner
from .config import _parse_codes_str
from .crawl_runner import _run_crawl
from .identity_constants import VERSION
from .sandbox import module_sandbox
from .url_utils import normalize_target

# ═══════════════════════════════════════════════════════════════════════════
#   CLI MODE
# ═══════════════════════════════════════════════════════════════════════════


def _cli_mode(args: List[str]):
    """Non-interactive CLI for scripted / automated use."""
    ap = argparse.ArgumentParser(
        prog="ODirHunt",
        description=f"ODirHunt {VERSION} — Web Inventory Crawler & Recon Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example: python3 ODirHunt.py -t https://example.com --depth 3 --js-hunt"
    )
    ap.add_argument("-t",  "--target",    default=None,
                    help="Target URL (e.g. https://example.com)")
    ap.add_argument("-d",  "--depth",     type=int,   default=2,
                    metavar="N",          help="Max crawl depth (default: 2)")
    ap.add_argument("--threads",          type=int,   default=20,
                    metavar="N",          help="Worker threads (default: 20)")
    ap.add_argument("--max-pages",        type=int,   default=2000,
                    metavar="N",          help="Max pages to crawl (default: 2000)")
    ap.add_argument("--delay",            type=float, default=0.0,
                    metavar="F",          help="Per-request delay seconds (default: 0)")
    ap.add_argument("--jitter",           type=float, default=0.0,
                    metavar="F",          help="Random jitter added to delay (default: 0)")
    ap.add_argument("--timeout",          type=int,   default=10,
                    metavar="N",          help="Request timeout seconds (default: 10)")
    ap.add_argument("-o",  "--output",    default="odirhunt_results",
                    metavar="DIR",        help="Output directory")
    ap.add_argument("--proxy",            default=None,
                    metavar="URL",        help="HTTP proxy (e.g. http://127.0.0.1:8080)")
    ap.add_argument("--no-tls",           action="store_true",
                    help="Disable TLS certificate verification")
    ap.add_argument("--no-sitemap",       action="store_true",
                    help="Skip sitemap discovery")
    ap.add_argument("--no-robots",        action="store_true",
                    help="Ignore robots.txt")
    ap.add_argument("--js-hunt",          action="store_true",
                    help="Enable JavaScript endpoint extraction")
    ap.add_argument("--waf",              action="store_true",
                    help="Enable WAF detection probing")
    ap.add_argument("--secrets",          action="store_true",
                    help="Hunt API keys/secrets in responses (default on)")
    ap.add_argument("--no-secrets",       action="store_true",
                    help="Disable secret hunter")
    ap.add_argument("--params",           action="store_true",
                    help="Mine query/form parameters (default on)")
    ap.add_argument("--no-params",        action="store_true",
                    help="Disable parameter mining")
    ap.add_argument("--allow-private",    action="store_true",
                    help="Allow crawling private/link-local targets")
    ap.add_argument("--sandbox",          action="store_true",
                    help="Offline self-test (no network)")
    ap.add_argument("--quiet",            action="store_true",
                    help="Suppress per-URL output")
    ap.add_argument("--ua",               default=None,
                    metavar="STRING",     help="Fixed User-Agent string")
    ap.add_argument("--codes",            default=None,
                    metavar="CODES",      help="Filter status codes, e.g. 200,301,403")

    ap.add_argument("--version", action="version", version=f"ODirHunt {VERSION}")

    ns = ap.parse_args(args)

    if getattr(ns, "sandbox", False):
        module_sandbox()
        return

    if not ns.target:
        ap.error("--target/-t is required (unless --sandbox)")

    cfg = state.CFG
    cfg.target           = normalize_target(ns.target)
    cfg.max_depth        = ns.depth
    cfg.threads          = ns.threads
    cfg.max_pages        = ns.max_pages
    cfg.delay            = ns.delay
    cfg.jitter           = ns.jitter
    cfg.timeout          = ns.timeout
    cfg.output_dir       = ns.output
    cfg.proxy            = ns.proxy
    cfg.verify_tls       = not ns.no_tls
    cfg.use_sitemap      = not ns.no_sitemap
    cfg.respect_robots   = not ns.no_robots
    cfg.js_hunt_flag     = ns.js_hunt
    cfg.detect_waf_flag  = ns.waf
    cfg.secret_hunt      = not getattr(ns, "no_secrets", False)
    cfg.param_mine       = not getattr(ns, "no_params", False)
    if getattr(ns, "secrets", False):
        cfg.secret_hunt = True
    if getattr(ns, "params", False):
        cfg.param_mine = True
    cfg.allow_private    = bool(getattr(ns, "allow_private", False))
    cfg.quiet            = ns.quiet
    cfg.fixed_ua         = ns.ua
    cfg.rotate_ua        = ns.ua is None
    if ns.codes:
        cfg.codes = _parse_codes_str(ns.codes)

    banner()
    _run_crawl()
