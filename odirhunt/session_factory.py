from __future__ import annotations

from .config import ODirHuntConfig
from .optional_deps import HTTPAdapter, Retry, requests

# ═══════════════════════════════════════════════════════════════════════════
#   SESSION FACTORY
# ═══════════════════════════════════════════════════════════════════════════


def _make_session(cfg: ODirHuntConfig) -> "requests.Session":
    s = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=cfg.threads,
        pool_maxsize=cfg.threads * 2,
    )
    s.mount("http://",  adapter)
    s.mount("https://", adapter)
    if cfg.proxy:
        s.proxies = {"http": cfg.proxy, "https": cfg.proxy}
    return s
