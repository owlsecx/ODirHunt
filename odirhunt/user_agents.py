from __future__ import annotations

import random
from typing import List, Optional

# ═══════════════════════════════════════════════════════════════════════════
#   USER AGENTS — Extended Pool
# ═══════════════════════════════════════════════════════════════════════════

DEFAULT_UAS: List[str] = [
    # Chrome / Linux
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    # Chrome / Windows
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    # Firefox / Linux
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    # Firefox / Windows
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) "
    "Gecko/20100101 Firefox/125.0",
    # Safari / macOS
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    # Edge
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0",
    # Googlebot
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    # curl
    "curl/8.6.0",
    # Lynx
    "Lynx/2.9.0dev.12 libwww-FM/2.14 SSL-MM/1.4.1",
    # wget
    "Wget/1.21.4",
    # Python requests
    "python-requests/2.32.0",
]


def pick_ua(custom: Optional[str], rotate: bool) -> str:
    if custom:
        return custom
    return random.choice(DEFAULT_UAS) if rotate else DEFAULT_UAS[0]
