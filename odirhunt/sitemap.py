from __future__ import annotations

import re
from typing import List, Set
from urllib.parse import urljoin

from .logging_setup import _log
from .url_utils import clean_url

# ═══════════════════════════════════════════════════════════════════════════
#   SITEMAP DISCOVERY
# ═══════════════════════════════════════════════════════════════════════════


def discover_sitemaps(base: str, session, ua: str,
                      verify: bool, timeout: int) -> List[str]:
    found: Set[str] = set()
    # Standard locations
    for path in ("/sitemap.xml", "/sitemap_index.xml",
                 "/sitemap-index.xml", "/sitemaps.xml",
                 "/wp-sitemap.xml", "/sitemap/sitemap.xml",
                 "/news-sitemap.xml", "/video-sitemap.xml"):
        found.add(urljoin(base, path))
    # Also check robots.txt
    try:
        r = session.get(urljoin(base, "/robots.txt"),
                         headers={"User-Agent": ua},
                         timeout=timeout, verify=verify,
                         allow_redirects=True)
        if 200 <= r.status_code < 400:
            for line in r.text.splitlines():
                if line.lower().startswith("sitemap:"):
                    sm = line.split(":", 1)[1].strip()
                    if sm:
                        found.add(sm)
    except Exception:
        pass
    return sorted(found)


def fetch_sitemap_urls(sitemap_url: str, session, ua: str,
                       verify: bool, timeout: int,
                       depth: int = 0) -> List[str]:
    """Recursively fetch sitemap URLs including sitemap indexes."""
    if depth > 3:
        return []
    out: List[str] = []
    try:
        r = session.get(sitemap_url,
                         headers={"User-Agent": ua},
                         timeout=timeout, verify=verify,
                         allow_redirects=True)
        if not (200 <= r.status_code < 400) or not r.text:
            return []
        txt = r.text.strip()

        # Sitemap index → recurse
        if "<sitemapindex" in txt.lower():
            sub_sitemaps = re.findall(r"<loc>\s*(.*?)\s*</loc>", txt, re.I)
            for sub in sub_sitemaps[:20]:
                out.extend(fetch_sitemap_urls(
                    sub.strip(), session, ua, verify, timeout, depth + 1))
        else:
            # Regular sitemap
            urls = re.findall(r"<loc>\s*(.*?)\s*</loc>", txt, re.I)
            out  = [clean_url(u.strip()) for u in urls if u.strip()]
    except Exception as exc:
        _log.debug("fetch_sitemap_urls: %s", exc)
    return out
