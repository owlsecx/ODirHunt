from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from .colour_engine import C

# ═══════════════════════════════════════════════════════════════════════════
#   DATA MODEL
# ═══════════════════════════════════════════════════════════════════════════


@dataclass
class Finding:
    url:            str
    status:         Optional[int]
    final_url:      Optional[str]
    redirects:      List[str]
    content_type:   Optional[str]
    size:           Optional[int]
    title:          Optional[str]
    error:          Optional[str]
    server:         Optional[str]         = None
    powered_by:     Optional[str]         = None
    csp:            Optional[str]         = None
    x_frame:        Optional[str]         = None
    hsts:           Optional[str]         = None
    cors:           Optional[str]         = None
    forms:          Optional[List[str]]   = None
    tech:           Optional[List[str]]   = None
    waf:            Optional[str]         = None
    sec_score:      int                   = 0
    sec_missing:    Optional[List[str]]   = None
    sec_weaknesses: Optional[List[str]]   = None
    comments_count: int                   = 0
    js_endpoints:   Optional[List[str]]   = None
    depth:          int                   = 0
    response_ms:    Optional[int]         = None
    timestamp:      str                   = ""
    hash_md5:       Optional[str]         = None
    secrets:        Optional[List[Dict]]  = None
    params:         Optional[List[str]]   = None


def status_color(code: Optional[int]) -> str:
    if code is None:        return C.RED
    if 200 <= code < 300:   return C.GREEN
    if 300 <= code < 400:   return C.YELLOW
    if code == 403:         return C.ORANGE
    if 400 <= code < 500:   return C.YELLOW
    if code >= 500:         return C.RED
    return C.DIM
