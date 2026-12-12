from __future__ import annotations

from typing import List
from urllib.parse import urlparse

from . import session_state as state
from .banner import banner
from .colour_engine import C, clr
from .config import _parse_codes_str
from .export_suite import _save_findings
from .finding_model import Finding, status_color
from .print_helpers import clear, nfo, ok, print_header, row, safe_print, section, warn
from .prompt_helpers import _prompt, _prompt_bool, _prompt_float, _prompt_int
from .url_utils import normalize_target

# ═══════════════════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES — report / export / settings
# ═══════════════════════════════════════════════════════════════════════════


def module_last_report():
    clear(); banner()
    print_header("Last Report")
    print()

    if state.LAST_RESULTS is None:
        warn("No results yet — run a crawl first.")
        return

    row("Target",    state.LAST_RESULTS.get("target", "—"))
    row("Timestamp", state.LAST_RESULTS.get("timestamp", "—"))
    row("Elapsed",   f"{state.LAST_RESULTS.get('elapsed_s', '?')}s")

    s = state.LAST_RESULTS.get("summary", {})
    row("Visited",   s.get("visited", 0))
    row("Found",     s.get("found", 0),   val_color=C.GREEN)
    row("Errors",    s.get("errors", 0),  val_color=C.RED if s.get("errors") else C.DIM)

    tech = s.get("tech_seen", [])
    if tech:
        row("Tech", ", ".join(tech[:12]), val_color=C.BLUE)

    waf = s.get("waf_detected")
    if waf:
        row("WAF", waf, val_color=C.PURPLE)

    paths = state.LAST_RESULTS.get("paths", {})
    if paths:
        section("Saved Files")
        for fmt, p in paths.items():
            safe_print("  " + clr("│", C.YELLOW) + "  " +
                        clr(f"{fmt.upper():8}", C.CYAN) +
                        clr(p, C.WHITE))

    findings = state.LAST_RESULTS.get("findings", [])
    if findings:
        section(f"Findings Preview  ({len(findings)} total)")
        for f in findings[:40]:
            cc = status_color(f.get("status"))
            tl = f.get("title", "")
            tl_str = clr(f' "{tl[:40]}"', C.DIM) if tl else ""
            safe_print("  " + clr(f'[{f.get("status", "-")}]', cc) +
                        "  " + clr(f.get("url", "?")[:62], C.WHITE) +
                        tl_str)
        if len(findings) > 40:
            nfo(f"  … {len(findings)-40} more — see exported files")


def module_export():
    clear(); banner()
    print_header("Export Results")
    print()

    if state.LAST_RESULTS is None:
        warn("No results — run a crawl first.")
        return

    cfg          = state.CFG
    findings_raw = state.LAST_RESULTS.get("findings", [])
    summary      = state.LAST_RESULTS.get("summary", {})
    elapsed      = state.LAST_RESULTS.get("elapsed_s", 0.0)

    if not findings_raw:
        warn("No findings to export.")
        return

    # Reconstruct Finding objects for re-export
    findings: List[Finding] = []
    for d in findings_raw:
        try:
            f = Finding(**{k: d.get(k) for k in Finding.__dataclass_fields__})
            findings.append(f)
        except Exception:
            pass

    section("Export Options")
    cfg.save_jsonl = _prompt_bool("Save JSONL?",        cfg.save_jsonl)
    cfg.save_csv   = _prompt_bool("Save CSV?",          cfg.save_csv)
    cfg.save_txt   = _prompt_bool("Save TXT?",          cfg.save_txt)
    cfg.save_json  = _prompt_bool("Save JSON (full)?",  cfg.save_json)
    cfg.save_html  = _prompt_bool("Save HTML report?",  cfg.save_html)
    cfg.output_dir = _prompt("Output directory",        cfg.output_dir)

    print()
    label = (urlparse(state.LAST_RESULTS.get("target", "")).netloc
             .replace(".", "_").replace(":", "_")) or "export"
    paths = _save_findings(findings, summary, cfg, elapsed, label)
    section("Saved")
    for fmt, p in paths.items():
        ok(f"{fmt.upper():8} → {p}")


def module_settings():
    clear(); banner()
    print_header("Settings & Configuration")
    print()
    cfg = state.CFG

    section("Crawl")
    row("Target",           cfg.target or "(not set)")
    row("Threads",          cfg.threads)
    row("Max pages",        cfg.max_pages)
    row("Max depth",        cfg.max_depth)
    row("Delay (s)",        cfg.delay)
    row("Jitter (s)",       cfg.jitter)
    row("Timeout (s)",      cfg.timeout)
    row("TLS verify",       cfg.verify_tls)
    row("Follow redirects", cfg.follow_redirects)
    row("Rotate UA",        cfg.rotate_ua)
    row("Proxy",            cfg.proxy or "none")
    row("Use sitemap",      cfg.use_sitemap)
    row("Respect robots",   cfg.respect_robots)
    row("Skip binary exts", cfg.skip_binary_ext)
    row("Include assets",   cfg.include_assets)

    section("Features")
    row("Detect tech",      cfg.detect_tech_flag)
    row("Detect WAF",       cfg.detect_waf_flag)
    row("Sec headers",      cfg.analyze_sec_headers)
    row("Extract forms",    cfg.extract_forms)
    row("Extract comments", cfg.extract_comments)
    row("JS endpoint hunt", cfg.js_hunt_flag)
    row("Quiet mode",       cfg.quiet)

    section("Filters")
    row("Status codes",     cfg.codes or "all")
    row("Content types",    cfg.allow_types or "all")
    row("Min size",         cfg.min_size or "—")
    row("Max size",         cfg.max_size or "—")
    row("Title contains",   cfg.title_contains or "—")
    row("Exclude patterns", cfg.exclude_patterns or "—")
    row("Include patterns", cfg.include_patterns or "—")

    section("Output")
    row("Output dir",       cfg.output_dir)
    row("Save JSONL",       cfg.save_jsonl)
    row("Save CSV",         cfg.save_csv)
    row("Save TXT",         cfg.save_txt)
    row("Save JSON",        cfg.save_json)
    row("Save HTML",        cfg.save_html)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    section("Crawl Settings")
    new_target = _prompt("Target URL", cfg.target or "")
    if new_target:
        cfg.target = normalize_target(new_target)
    cfg.threads           = _prompt_int("Threads",           cfg.threads,   1, 500)
    cfg.max_pages         = _prompt_int("Max pages",         cfg.max_pages, 1, 200000)
    cfg.max_depth         = _prompt_int("Max depth",         cfg.max_depth, 0, 30)
    cfg.delay             = _prompt_float("Delay (s)",       cfg.delay)
    cfg.jitter            = _prompt_float("Jitter (s)",      cfg.jitter)
    cfg.timeout           = _prompt_int("Timeout (s)",       cfg.timeout,   1, 180)
    cfg.verify_tls        = _prompt_bool("Verify TLS?",      cfg.verify_tls)
    cfg.follow_redirects  = _prompt_bool("Follow redirects?",cfg.follow_redirects)
    cfg.rotate_ua         = _prompt_bool("Rotate User-Agent?",cfg.rotate_ua)
    proxy_in = _prompt("Proxy (e.g. http://127.0.0.1:8080 or blank)", cfg.proxy or "")
    cfg.proxy             = proxy_in if proxy_in else None
    cfg.use_sitemap       = _prompt_bool("Use sitemap?",     cfg.use_sitemap)
    cfg.respect_robots    = _prompt_bool("Respect robots.txt?", cfg.respect_robots)
    cfg.skip_binary_ext   = _prompt_bool("Skip binary extensions?", cfg.skip_binary_ext)
    cfg.include_assets    = _prompt_bool("Include JS/CSS assets?",  cfg.include_assets)

    section("Feature Toggles")
    cfg.detect_tech_flag    = _prompt_bool("Detect technologies?",     cfg.detect_tech_flag)
    cfg.detect_waf_flag     = _prompt_bool("Detect WAF/CDN?",          cfg.detect_waf_flag)
    cfg.analyze_sec_headers = _prompt_bool("Analyze security headers?", cfg.analyze_sec_headers)
    cfg.extract_forms       = _prompt_bool("Extract form details?",     cfg.extract_forms)
    cfg.extract_comments    = _prompt_bool("Extract HTML comments?",    cfg.extract_comments)
    cfg.js_hunt_flag        = _prompt_bool("JS endpoint hunting?",      cfg.js_hunt_flag)
    cfg.quiet               = _prompt_bool("Quiet mode (suppress live URLs)?", cfg.quiet)

    section("Filters")
    codes_str = _prompt("Status codes (e.g. 200,301,403 or 200-399 or blank=all)", "")
    cfg.codes = _parse_codes_str(codes_str) if codes_str else None
    types_str = _prompt("Content types (e.g. text/html,json or blank=all)", "")
    cfg.allow_types = [x.strip() for x in types_str.split(",")
                       if x.strip()] or None
    cfg.title_contains = _prompt("Title must contain (blank=any)", "") or None
    min_str = _prompt("Min response size in bytes (blank=none)", "")
    cfg.min_size = int(min_str) if min_str.isdigit() else None
    max_str = _prompt("Max response size in bytes (blank=none)", "")
    cfg.max_size = int(max_str) if max_str.isdigit() else None
    excl = _prompt("Exclude URL patterns (comma-sep regex, blank=none)", "")
    cfg.exclude_patterns = [x.strip() for x in excl.split(",") if x.strip()]
    incl = _prompt("Include URL patterns (comma-sep regex, blank=all)", "")
    cfg.include_patterns = [x.strip() for x in incl.split(",") if x.strip()]

    section("Output")
    cfg.output_dir = _prompt("Output directory", cfg.output_dir)
    cfg.save_jsonl = _prompt_bool("Save JSONL?",        cfg.save_jsonl)
    cfg.save_csv   = _prompt_bool("Save CSV?",          cfg.save_csv)
    cfg.save_txt   = _prompt_bool("Save TXT?",          cfg.save_txt)
    cfg.save_json  = _prompt_bool("Save JSON (full)?",  cfg.save_json)
    cfg.save_html  = _prompt_bool("Save HTML report?",  cfg.save_html)

    print()
    ok("Settings saved.")
