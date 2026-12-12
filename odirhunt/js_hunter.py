from __future__ import annotations

import re
from typing import Any, Dict, List, Set
from urllib.parse import urljoin

from .optional_deps import HAVE_BS4, BeautifulSoup
from .url_utils import clean_url, same_origin

# ═══════════════════════════════════════════════════════════════════════════
#   JS ENDPOINT HUNTER
# ═══════════════════════════════════════════════════════════════════════════

_JS_ENDPOINT_PATTERNS = [
    # Fetch / axios / XHR
    r'(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*["\']([^"\']+)["\']',
    r'(?:\.open|XMLHttpRequest)\s*\(\s*["\'][A-Z]+["\'],\s*["\']([^"\']+)["\']',
    # REST paths
    r'["\'](?:\/api\/[^\s"\'<>{}\[\]]+)["\']',
    r'["\'](?:\/v\d+\/[^\s"\'<>{}\[\]]+)["\']',
    r'["\'](?:\/rest\/[^\s"\'<>{}\[\]]+)["\']',
    r'["\'](?:\/graphql[^\s"\'<>{}\[\]]*)["\']',
    # URL variables
    r'url\s*[:=]\s*["\']([^"\']+)["\']',
    r'endpoint\s*[:=]\s*["\']([^"\']+)["\']',
    r'baseURL?\s*[:=]\s*["\']([^"\']+)["\']',
    r'API_URL\s*[:=]\s*["\']([^"\']+)["\']',
    # Environment
    r'(?:process\.env|import\.meta\.env)\.\w+\s*[|?:=]+\s*["\']([^"\']+)["\']',
]


def extract_js_endpoints(js_content: str,
                          base_url: str = "") -> List[str]:
    """Extract potential API endpoints from JavaScript source."""
    found: Set[str] = set()
    for pat in _JS_ENDPOINT_PATTERNS:
        for m in re.finditer(pat, js_content, re.I):
            grp = m.group(1) if m.lastindex else m.group(0)
            grp = grp.strip()
            if not grp or len(grp) < 3 or len(grp) > 200:
                continue
            if grp.startswith(("http://", "https://")):
                found.add(grp)
            elif grp.startswith("/"):
                if base_url:
                    found.add(urljoin(base_url, grp))
                else:
                    found.add(grp)
    return sorted(found)


def hunt_js_files(session, base_url: str, html: str,
                  ua: str, timeout: int,
                  verify: bool) -> Dict[str, Any]:
    """Find all .js files in HTML and extract endpoints from each."""
    result = {"js_files": [], "endpoints": []}
    js_urls: Set[str] = set()

    if HAVE_BS4:
        try:
            soup = BeautifulSoup(html, "html.parser")
            for s in soup.find_all("script", src=True):
                src = (s.get("src") or "").strip()
                if src:
                    full = clean_url(urljoin(base_url, src))
                    if same_origin(full, base_url) and full.endswith(".js"):
                        js_urls.add(full)
        except Exception:
            pass
    else:
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
            src = m.group(1).strip()
            if src:
                full = clean_url(urljoin(base_url, src))
                if same_origin(full, base_url):
                    js_urls.add(full)

    all_endpoints: Set[str] = set()
    for js_url in list(js_urls)[:30]:
        try:
            r = session.get(js_url,
                             headers={"User-Agent": ua},
                             timeout=timeout,
                             verify=verify)
            if 200 <= r.status_code < 300:
                eps = extract_js_endpoints(r.text, base_url)
                result["js_files"].append({
                    "url": js_url,
                    "size": len(r.content),
                    "endpoints_found": len(eps),
                })
                all_endpoints.update(eps)
        except Exception:
            pass

    result["endpoints"] = sorted(all_endpoints)[:500]
    return result
