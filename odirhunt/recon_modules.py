from __future__ import annotations

import json
import os
import socket
from collections import defaultdict
from typing import Dict, List, Set
from urllib.parse import urljoin, urlparse

from . import session_state as state
from .banner import banner
from .colour_engine import C, clr
from .dns_recon import dns_recon
from .finding_model import status_color
from .js_hunter import hunt_js_files
from .optional_deps import HAVE_REQUESTS
from .print_helpers import (
    clear, err, human_size, nfo, ok, print_header, row, safe_print, section,
    ts_compact, warn,
)
from .prompt_helpers import _prompt, _prompt_bool
from .session_factory import _make_session
from .ssl_inspector import ssl_inspect
from .url_utils import normalize_target
from .user_agents import pick_ua
from .waf_detector import detect_waf

# ═══════════════════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES — recon
# ═══════════════════════════════════════════════════════════════════════════


def module_robots_inspect():
    clear(); banner()
    print_header("Robots.txt Inspector")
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

    nfo("Fetching robots.txt…")
    session = _make_session(cfg)
    ua      = pick_ua(cfg.fixed_ua, cfg.rotate_ua)

    try:
        r = session.get(
            urljoin(target, "/robots.txt"),
            headers={"User-Agent": ua},
            timeout=cfg.timeout,
            verify=cfg.verify_tls)

        if r.status_code == 200:
            ok("robots.txt found")
            section("Content")
            lines    = r.text.splitlines()
            crawlers: Dict[str, List[str]] = defaultdict(list)
            cur_ua   = "*"
            for line in lines:
                ll = line.strip().lower()
                if ll.startswith("user-agent:"):
                    cur_ua = line.split(":", 1)[1].strip()
                    safe_print("  " + clr("│", C.YELLOW) + "  " +
                                clr(line, C.MAGENTA))
                elif ll.startswith("disallow:"):
                    crawlers[cur_ua].append(line.split(":", 1)[1].strip())
                    safe_print("  " + clr("│", C.YELLOW) + "  " +
                                clr(line, C.ORANGE))
                elif ll.startswith("allow:"):
                    safe_print("  " + clr("│", C.YELLOW) + "  " +
                                clr(line, C.GREEN))
                elif ll.startswith("sitemap:"):
                    safe_print("  " + clr("│", C.YELLOW) + "  " +
                                clr(line, C.CYAN))
                elif ll.startswith("crawl-delay:"):
                    safe_print("  " + clr("│", C.YELLOW) + "  " +
                                clr(line, C.BLUE))
                elif line.strip():
                    safe_print("  " + clr("│", C.YELLOW) + "  " +
                                clr(line, C.DIM))
            # Summary
            section("Summary")
            row("Total lines",   len(lines))
            row("User-agents",   len(crawlers))
            for ua_key, disallows in list(crawlers.items())[:5]:
                row(f"  {ua_key[:20]}", f"{len(disallows)} disallow rules")
        else:
            warn(f"robots.txt HTTP status: {r.status_code}")
    except Exception as e:
        err(f"Failed to fetch robots.txt: {e}")


def module_js_hunt():
    clear(); banner()
    print_header("JavaScript Endpoint Hunter")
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

    nfo(f"Fetching {target} …")
    session = _make_session(cfg)
    ua      = pick_ua(cfg.fixed_ua, cfg.rotate_ua)

    try:
        r = session.get(target,
                         headers={"User-Agent": ua},
                         timeout=cfg.timeout,
                         verify=cfg.verify_tls)
        if 200 <= r.status_code < 400:
            result = hunt_js_files(
                session, target, r.text or "",
                ua, cfg.timeout, cfg.verify_tls)

            section(f"JS Files Found ({len(result['js_files'])})")
            for jf in result["js_files"]:
                safe_print("  " + clr("│", C.YELLOW) +
                            "  " + clr(jf["url"][:65], C.WHITE) +
                            clr(f"  [{human_size(jf['size'])}]", C.DIM) +
                            clr(f"  {jf['endpoints_found']} endpoints", C.TEAL))

            section(f"Endpoints Discovered ({len(result['endpoints'])})")
            for ep in result["endpoints"][:50]:
                safe_print("  " + clr("│", C.YELLOW) + "  " +
                            clr(ep[:70], C.TEAL))
            if len(result["endpoints"]) > 50:
                nfo(f"  … {len(result['endpoints'])-50} more")

            if _prompt_bool("Save results to file?"):
                os.makedirs(cfg.output_dir, exist_ok=True)
                p = os.path.join(cfg.output_dir,
                                  f"odirhunt_js_{ts_compact()}.json")
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(result, fh, indent=2, ensure_ascii=False)
                ok(f"Saved: {p}")
        else:
            warn(f"Target responded with HTTP {r.status_code}")
    except Exception as e:
        err(f"Error: {e}")


def module_waf_detect():
    clear(); banner()
    print_header("WAF / CDN Detector")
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
    session = _make_session(cfg)

    section("Probing…")
    probes = [
        ("Normal request",       target, {}),
        ("SQLi probe",           target + "?id=1'--", {}),
        ("XSS probe",            target + "?q=<script>", {}),
        ("Path traversal probe", target + "/../../../etc/passwd", {}),
        ("Scanner UA probe",     target, {"User-Agent": "sqlmap/1.0"}),
    ]

    detected_wafs: Set[str] = set()
    for label, url, extra_hdrs in probes:
        try:
            ua   = pick_ua(cfg.fixed_ua, cfg.rotate_ua)
            hdrs = {"User-Agent": ua}
            hdrs.update(extra_hdrs)
            r = session.get(url, headers=hdrs,
                             timeout=cfg.timeout,
                             verify=cfg.verify_tls,
                             allow_redirects=True)
            waf = detect_waf(dict(r.headers), r.text, r.status_code)
            status_marker = clr(f"[{r.status_code}]", status_color(r.status_code))
            waf_str       = clr(f" 🛡 {waf}", C.PURPLE + C.BOLD) if waf else clr(" (none detected)", C.DIM)
            safe_print(f"  {status_marker}  {clr(label, C.WHITE)}{waf_str}")
            if waf:
                detected_wafs.add(waf)
        except Exception as e:
            safe_print(f"  " + clr("[err]", C.RED) + f"  {label}: {e}")

    print()
    if detected_wafs:
        ok(f"WAF/CDN detected: {', '.join(detected_wafs)}")
    else:
        nfo("No WAF/CDN signatures detected (may still be present).")


def module_ssl_inspect():
    clear(); banner()
    print_header("SSL / TLS Certificate Inspector")
    print()

    cfg    = state.CFG
    target = _prompt("Target URL", cfg.target or "")
    if not target:
        err("No target.")
        return
    target = normalize_target(target)
    parsed = urlparse(target)
    host   = parsed.hostname or ""
    port   = parsed.port or 443

    if not host:
        err("Cannot extract hostname.")
        return
    if parsed.scheme != "https":
        warn("Target does not use HTTPS — TLS inspection limited.")
        return

    nfo(f"Connecting to {host}:{port}…")
    result = ssl_inspect(host, port)

    if "error" in result:
        err(f"SSL error: {result['error']}")
        return

    section("Certificate Info")
    row("Subject CN",       result.get("subject_cn", "?"))
    row("Issuer",           result.get("issuer_o", "?"))
    row("Issuer CN",        result.get("issuer_cn", "?"))
    row("TLS Version",      result.get("tls_version", "?"))
    row("Cipher Suite",     result.get("cipher_suite", "?"))
    row("Key Bits",         result.get("cipher_bits", "?"))
    row("Valid From",       result.get("not_before", "?"))
    row("Valid Until",      result.get("not_after", "?"))
    days = result.get("days_remaining")
    if days is not None:
        color_days = C.RED if days <= 30 else (C.YELLOW if days <= 90 else C.GREEN)
        row("Days Remaining",   days, val_color=color_days)
    row("Expired",          result.get("expired", "?"),
        val_color=C.RED if result.get("expired") else C.GREEN)

    if result.get("weak_cipher"):
        warn("Weak cipher suite detected!")

    sans = result.get("sans", [])
    if sans:
        section(f"Subject Alternative Names ({len(sans)})")
        for san in sans[:20]:
            safe_print("  " + clr("│", C.YELLOW) + "  " + clr(san, C.CYAN))
        if len(sans) > 20:
            nfo(f"  … {len(sans)-20} more SANs")


def module_dns_recon():
    clear(); banner()
    print_header("DNS Recon")
    print()

    cfg    = state.CFG
    target = _prompt("Target URL / Hostname", cfg.target or "")
    if not target:
        err("No target.")
        return
    hostname = urlparse(normalize_target(target)).hostname or target

    nfo(f"Resolving {hostname}…")
    result = dns_recon(hostname)

    section("DNS Records")
    records = result.get("records", {})
    if not records:
        warn("No DNS records resolved.")
        return
    for rtype, vals in records.items():
        for v in vals:
            row(f"  {rtype}", v, val_color=C.TEAL)

    # Reverse PTR on first IP
    if "A" in records:
        for ip in records["A"][:3]:
            try:
                ptr = socket.gethostbyaddr(ip)[0]
                row(f"  PTR ({ip})", ptr, val_color=C.DIM + C.WHITE)
            except Exception:
                pass
