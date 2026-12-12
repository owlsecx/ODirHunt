from __future__ import annotations

import os
from urllib.parse import urldefrag, urlparse

# ═══════════════════════════════════════════════════════════════════════════
#   URL UTILITIES
# ═══════════════════════════════════════════════════════════════════════════

_SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp",
    ".tiff", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".webm",
    ".zip", ".tar", ".gz", ".bz2", ".rar", ".7z",
    ".exe", ".dmg", ".deb", ".rpm", ".apk",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}


def normalize_target(t: str) -> str:
    t = (t or "").strip().rstrip("/")
    if not t:
        return ""
    if not t.startswith(("http://", "https://")):
        t = "https://" + t
    return t + "/"


def same_origin(a: str, origin: str) -> bool:
    pa, po = urlparse(a), urlparse(origin)
    return (pa.scheme, pa.netloc) == (po.scheme, po.netloc)


def clean_url(u: str) -> str:
    u, _ = urldefrag(u)
    u = u.rstrip("?&")
    return u


def is_crawlable_ext(url: str) -> bool:
    path = urlparse(url).path.lower()
    suffix = os.path.splitext(path)[1]
    return suffix not in _SKIP_EXT


def url_fingerprint(url: str) -> str:
    """Canonical key for dedup — strip trailing slash, lowcase scheme+host."""
    p = urlparse(url)
    canonical = f"{p.scheme.lower()}://{p.netloc.lower()}{p.path.rstrip('/')}"
    if p.query:
        canonical += "?" + p.query
    return canonical


def extract_domain(url: str) -> str:
    return urlparse(url).netloc
