from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urljoin

from .logging_setup import _log
from .optional_deps import HAVE_BS4, BeautifulSoup
from .url_utils import clean_url

# ═══════════════════════════════════════════════════════════════════════════
#   HTML PARSING
# ═══════════════════════════════════════════════════════════════════════════


def parse_links(base_url: str, html: str,
                include_assets: bool = False) -> List[str]:
    """Extract all navigable links from HTML."""
    out: List[str] = []
    if not HAVE_BS4:
        for m in re.finditer(r'href=["\']([^"\']+)["\']', html, re.I):
            href = m.group(1).strip()
            if href.startswith(("mailto:", "tel:", "javascript:", "#", "data:")):
                continue
            out.append(clean_url(urljoin(base_url, href)))
        return out
    try:
        soup = BeautifulSoup(html, "html.parser")
        # anchor tags
        for a in soup.find_all("a", href=True):
            href = (a.get("href") or "").strip()
            if not href or href.startswith(("mailto:", "tel:", "javascript:",
                                             "#", "data:")):
                continue
            out.append(clean_url(urljoin(base_url, href)))
        if include_assets:
            # script src
            for tag in soup.find_all("script", src=True):
                src = (tag.get("src") or "").strip()
                if src and not src.startswith(("javascript:", "data:")):
                    out.append(clean_url(urljoin(base_url, src)))
            # link href (CSS, etc.)
            for tag in soup.find_all("link", href=True):
                href = (tag.get("href") or "").strip()
                if href and not href.startswith(("javascript:", "data:")):
                    out.append(clean_url(urljoin(base_url, href)))
            # form actions
            for form in soup.find_all("form", action=True):
                action = (form.get("action") or "").strip()
                if action and not action.startswith(("javascript:", "#")):
                    out.append(clean_url(urljoin(base_url, action)))
    except Exception as exc:
        _log.debug("parse_links error: %s", exc)
    return out


def get_title(html: str) -> str:
    if HAVE_BS4:
        try:
            soup = BeautifulSoup(html, "html.parser")
            t = soup.title.string if soup.title else ""
            return (t or "").strip()[:200]
        except Exception:
            pass
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return (m.group(1) or "").strip()[:200] if m else ""


def get_meta(html: str) -> Dict[str, str]:
    """Extract useful meta tags."""
    meta: Dict[str, str] = {}
    if not HAVE_BS4:
        return meta
    try:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("meta"):
            name = tag.get("name", "") or tag.get("property", "")
            content = tag.get("content", "")
            if name and content:
                meta[name.lower()] = content[:300]
    except Exception:
        pass
    return meta


def detect_forms_advanced(html: str) -> List[Dict[str, Any]]:
    """Extract form details: action, method, input names."""
    forms_out: List[Dict[str, Any]] = []
    if not HAVE_BS4:
        return forms_out
    try:
        soup = BeautifulSoup(html, "html.parser")
        for form in soup.find_all("form"):
            action  = form.get("action", "")
            method  = form.get("method", "get").upper()
            inputs  = [
                {"name": i.get("name",""), "type": i.get("type","text")}
                for i in form.find_all(["input","textarea","select"])
                if i.get("name")
            ]
            fl = str(form).lower()
            kind = "generic"
            if any(k in fl for k in ["password","passwd","login","signin"]):
                kind = "login"
            elif any(k in fl for k in ["search","query","q="]):
                kind = "search"
            elif any(k in fl for k in ["file","upload"]):
                kind = "upload"
            elif "register" in fl or "signup" in fl:
                kind = "register"
            elif "email" in fl or "newsletter" in fl:
                kind = "subscribe"
            elif "contact" in fl:
                kind = "contact"
            forms_out.append({
                "kind":   kind,
                "action": action,
                "method": method,
                "inputs": inputs[:20],
            })
    except Exception as exc:
        _log.debug("detect_forms_advanced: %s", exc)
    return forms_out


def detect_comments(html: str) -> List[str]:
    """Extract HTML comments — sometimes contain credentials or paths."""
    comments = re.findall(r'<!--(.*?)-->', html, re.S)
    out = []
    for c in comments:
        c = c.strip()
        if len(c) > 5 and len(c) < 500:
            out.append(c[:300])
    return out[:20]
