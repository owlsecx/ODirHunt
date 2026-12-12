from __future__ import annotations

from typing import List, Optional
from urllib.parse import urljoin
from urllib.robotparser import RobotFileParser

from .logging_setup import _log

# ═══════════════════════════════════════════════════════════════════════════
#   ROBOTS GUARD
# ═══════════════════════════════════════════════════════════════════════════


class RobotsGuard:
    def __init__(self, base: str, ua: str,
                 session, verify: bool, timeout: int):
        self.base           = base
        self.ua             = ua
        self.session        = session
        self.verify         = verify
        self.timeout        = timeout
        self.rp             = RobotFileParser()
        self.loaded         = False
        self.disallow_paths: List[str] = []
        self.allow_paths:    List[str] = []
        self.sitemap_urls:   List[str] = []
        self.crawl_delay:    Optional[float] = None

    def load(self) -> bool:
        url = urljoin(self.base, "/robots.txt")
        try:
            r = self.session.get(
                url,
                headers={"User-Agent": self.ua},
                timeout=self.timeout,
                allow_redirects=True,
                verify=self.verify)
            if 200 <= r.status_code < 400:
                lines = r.text.splitlines()
                self.rp.parse(lines)
                self.loaded = True
                for line in lines:
                    ll = line.strip().lower()
                    if ll.startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path:
                            self.disallow_paths.append(path)
                    elif ll.startswith("allow:"):
                        path = line.split(":", 1)[1].strip()
                        if path:
                            self.allow_paths.append(path)
                    elif ll.startswith("sitemap:"):
                        sm = line.split(":", 1)[1].strip()
                        if sm:
                            self.sitemap_urls.append(sm)
                    elif ll.startswith("crawl-delay:"):
                        try:
                            self.crawl_delay = float(line.split(":", 1)[1].strip())
                        except Exception:
                            pass
                return True
        except Exception as exc:
            _log.debug("robots.txt load failed: %s", exc)
        return False

    def allowed(self, url: str) -> bool:
        if not self.loaded:
            return True
        try:
            return self.rp.can_fetch(self.ua, url)
        except Exception:
            return True
