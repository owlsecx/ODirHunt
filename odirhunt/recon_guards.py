from __future__ import annotations

import ipaddress
import re
import socket
from typing import Dict, List
from urllib.parse import parse_qs, urlparse

# ═══════════════════════════════════════════════════════════════════════════
#   v2.0 — SSRF GUARD / SECRET HUNTER / PARAM MINER
# ═══════════════════════════════════════════════════════════════════════════

_SECRET_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]"), "api_key"),
    (re.compile(r"(?i)(secret[_-]?key|client[_-]?secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{12,})['\"]"), "secret"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"(?i)ghp_[A-Za-z0-9]{30,}"), "github_token"),
    (re.compile(r"(?i)xox[baprs]-[A-Za-z0-9-]{20,}"), "slack_token"),
    (re.compile(r"-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----"), "private_key"),
    (re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{6,})['\"]"), "password"),
    (re.compile(r"(?i)bearer\s+([A-Za-z0-9\-._~+/]+=*)"), "bearer_token"),
]


def _host_is_blocked(host: str, allow_private: bool) -> bool:
    """Block private/link-local/metadata hosts unless allow_private."""
    if allow_private:
        return False
    if not host:
        return True
    h = host.lower().strip("[]")
    if h in ("localhost", "metadata.google.internal", "metadata"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return True
    except Exception:
        return False
    return False


def _url_blocked(url: str, allow_private: bool) -> bool:
    try:
        host = urlparse(url).hostname
        return _host_is_blocked(host or "", allow_private)
    except Exception:
        return True


def hunt_secrets(text: str, source_url: str = "") -> List[Dict[str, str]]:
    hits = []
    if not text:
        return hits
    sample = text[:500_000]  # cap
    for rx, kind in _SECRET_PATTERNS:
        for m in rx.finditer(sample):
            val = m.group(0)
            # redact middle
            red = val[:6] + "…" + val[-4:] if len(val) > 14 else "***"
            hits.append({"type": kind, "match": red, "url": source_url})
            if len(hits) >= 50:
                return hits
    return hits


def mine_params(url: str) -> Dict[str, List[str]]:
    """Extract query parameter names/values from a URL."""
    try:
        qs = parse_qs(urlparse(url).query, keep_blank_values=True)
        return {k: list(v) for k, v in qs.items()}
    except Exception:
        return {}
