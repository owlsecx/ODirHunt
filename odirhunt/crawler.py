from __future__ import annotations

import hashlib
import queue
import random
import re
import threading
import time
from typing import Dict, List, Optional, Set

from .colour_engine import C, clr
from .config import ODirHuntConfig
from .finding_model import Finding, status_color
from .html_parsing import (
    detect_comments, detect_forms_advanced, get_title, parse_links,
)
from .js_hunter import hunt_js_files
from .live_stats import LiveStats
from .optional_deps import requests
from .print_helpers import human_size, nfo, now_str, safe_print, warn
from .recon_guards import _url_blocked, hunt_secrets, mine_params
from .robots_guard import RobotsGuard
from .security_headers import analyze_security_headers
from .session_factory import _make_session
from .tech_fingerprint import detect_tech
from .url_utils import (
    clean_url, is_crawlable_ext, same_origin, url_fingerprint,
)
from .user_agents import pick_ua
from .waf_detector import detect_waf

# ═══════════════════════════════════════════════════════════════════════════
#   CRAWLER ENGINE
# ═══════════════════════════════════════════════════════════════════════════


class Crawler:
    def __init__(self, cfg: ODirHuntConfig):
        self.cfg              = cfg
        self.target           = cfg.target
        self.session          = _make_session(cfg)
        self.visited:     Set[str]           = set()
        self._visited_lock                   = threading.Lock()
        self.q:           queue.Queue        = queue.Queue()
        self.findings:    List[Finding]      = []
        self._findings_lock                  = threading.Lock()
        self.tech_seen:   Set[str]           = set()
        self.waf_seen:    Optional[str]      = None
        self.stop_evt                        = threading.Event()
        self.stats_codes: Dict[str, int]     = {}
        self._stats_lock                     = threading.Lock()
        self.total_found                     = 0
        self.total_errors                    = 0
        self.js_endpoints: Set[str]          = set()
        self.secrets_found: List[Dict]       = []
        self.params_found:  Set[str]         = set()

        ua_robots = pick_ua(cfg.fixed_ua, cfg.rotate_ua)
        self.robots = RobotsGuard(
            self.target, ua_robots,
            self.session, cfg.verify_tls, cfg.timeout)

        if cfg.respect_robots:
            loaded = self.robots.load()
            if loaded:
                nfo(f"robots.txt loaded  "
                    f"({len(self.robots.disallow_paths)} disallow paths)")
                if self.robots.crawl_delay:
                    nfo(f"robots.txt crawl-delay: {self.robots.crawl_delay}s (advisory)")
            else:
                warn("robots.txt unavailable — treating as allow-all")

    def stop(self):
        self.stop_evt.set()

    def enqueue(self, url: str, depth: int):
        if depth > self.cfg.max_depth:
            return
        url = clean_url(url)
        if not url or not url.startswith(("http://", "https://")):
            return
        if _url_blocked(url, self.cfg.allow_private):
            return
        if not same_origin(url, self.target):
            return
        if self.cfg.skip_binary_ext and not is_crawlable_ext(url):
            return
        # Pattern exclusion / inclusion
        if self.cfg.exclude_patterns:
            if any(re.search(p, url, re.I)
                   for p in self.cfg.exclude_patterns):
                return
        if self.cfg.include_patterns:
            if not any(re.search(p, url, re.I)
                       for p in self.cfg.include_patterns):
                return
        fp = url_fingerprint(url)
        with self._visited_lock:
            if fp in self.visited:
                return
            if len(self.visited) >= self.cfg.max_pages:
                return
            self.visited.add(fp)
        self.q.put((url, depth))

    def _passes_filters(self, f: Finding) -> bool:
        if f.status is not None and self.cfg.codes:
            if f.status not in self.cfg.codes:
                return False
        if f.content_type and self.cfg.allow_types:
            ct = f.content_type.lower()
            if not any(x.lower() in ct for x in self.cfg.allow_types):
                return False
        if f.size is not None:
            if self.cfg.min_size is not None and f.size < self.cfg.min_size:
                return False
            if self.cfg.max_size is not None and f.size > self.cfg.max_size:
                return False
        if self.cfg.title_contains:
            t = (f.title or "").lower()
            if self.cfg.title_contains.lower() not in t:
                return False
        return True

    def _fetch(self, url: str, depth: int) -> Finding:
        cfg  = self.cfg
        ua   = pick_ua(cfg.fixed_ua, cfg.rotate_ua)
        hdrs = {
            "User-Agent":      ua,
            "Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Connection":      "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }
        hdrs.update(cfg.extra_headers)

        if cfg.respect_robots and not self.robots.allowed(url):
            return Finding(
                url=url, status=None, final_url=None, redirects=[],
                content_type=None, size=None, title=None,
                error="blocked_by_robots",
                depth=depth, timestamp=now_str())

        t0 = time.time()
        try:
            r = self.session.get(
                url, headers=hdrs,
                timeout=cfg.timeout,
                allow_redirects=cfg.follow_redirects,
                verify=cfg.verify_tls,
                stream=False)
            elapsed_ms = int((time.time() - t0) * 1000)

            status     = r.status_code
            ct         = r.headers.get("Content-Type", "")
            final_url  = clean_url(r.url or url)
            redirects  = [clean_url(h.url) for h in r.history
                          if getattr(h, "url", None)]
            content    = r.content or b""
            size       = len(content)
            title      = ""
            html_str   = ""
            forms_detail: List[str] = []
            tech:         List[str] = []
            waf:          Optional[str] = None
            js_eps:       List[str] = []
            comments_cnt  = 0
            sec_analysis  = {}

            if ct and "html" in ct.lower() and content:
                html_str     = content.decode("utf-8", errors="ignore")
                title        = get_title(html_str)

                if cfg.extract_forms:
                    fd = detect_forms_advanced(html_str)
                    forms_detail = [f["kind"] for f in fd]

                if cfg.detect_tech_flag:
                    tech = detect_tech(html_str, dict(r.headers))

                if cfg.extract_comments:
                    comments_cnt = len(detect_comments(html_str))

                if cfg.js_hunt_flag:
                    jsh = hunt_js_files(
                        self.session, url, html_str,
                        ua, cfg.timeout, cfg.verify_tls)
                    js_eps = jsh.get("endpoints", [])
                    with self._findings_lock:
                        self.js_endpoints.update(js_eps)

            secrets_hit: List[Dict] = []
            params_hit: List[str] = []
            if cfg.secret_hunt and (html_str or content):
                blob = html_str or content.decode("utf-8", errors="ignore")
                secrets_hit = hunt_secrets(blob, url)
                if secrets_hit:
                    with self._findings_lock:
                        self.secrets_found.extend(secrets_hit)
            if cfg.param_mine:
                pm = mine_params(url)
                if pm:
                    params_hit = sorted(pm.keys())
                    with self._findings_lock:
                        self.params_found.update(params_hit)
                if html_str:
                    for m_form in re.finditer(
                            r'name=["\']([A-Za-z0-9_\-]{1,64})["\']', html_str):
                        params_hit.append(m_form.group(1))
                    if params_hit:
                        params_hit = sorted(set(params_hit))
                        with self._findings_lock:
                            self.params_found.update(params_hit)

            if cfg.detect_waf_flag:
                waf = detect_waf(dict(r.headers), html_str, status)
                if waf and not self.waf_seen:
                    self.waf_seen = waf

            if cfg.analyze_sec_headers:
                sec_analysis = analyze_security_headers(dict(r.headers))

            # MD5 of response body
            body_hash = hashlib.md5(content).hexdigest() if content else None

            return Finding(
                url=url, status=status, final_url=final_url,
                redirects=redirects, content_type=ct, size=size,
                title=title, error=None,
                server=sec_analysis.get("server") or None,
                powered_by=sec_analysis.get("powered_by") or None,
                csp=(sec_analysis.get("present", {}).get("CSP") or None),
                x_frame=(sec_analysis.get("present", {}).get("X-Frame-Options") or None),
                hsts=(sec_analysis.get("present", {}).get("HSTS") or None),
                cors=(sec_analysis.get("present", {}).get("CORS") or None),
                forms=list(set(forms_detail)) or None,
                tech=tech or None,
                waf=waf,
                sec_score=sec_analysis.get("score", 0),
                sec_missing=sec_analysis.get("missing") or None,
                sec_weaknesses=sec_analysis.get("weaknesses") or None,
                comments_count=comments_cnt,
                js_endpoints=js_eps[:50] or None,
                depth=depth,
                response_ms=elapsed_ms,
                timestamp=now_str(),
                hash_md5=body_hash,
                secrets=secrets_hit[:20] or None,
                params=params_hit[:40] or None,
            )

        except requests.exceptions.SSLError as e:
            return Finding(
                url=url, status=None, final_url=None, redirects=[],
                content_type=None, size=None, title=None,
                error=f"ssl:{str(e)[:120]}",
                depth=depth, timestamp=now_str())
        except requests.exceptions.ConnectionError as e:
            return Finding(
                url=url, status=None, final_url=None, redirects=[],
                content_type=None, size=None, title=None,
                error=f"conn:{str(e)[:120]}",
                depth=depth, timestamp=now_str())
        except requests.exceptions.Timeout:
            return Finding(
                url=url, status=None, final_url=None, redirects=[],
                content_type=None, size=None, title=None,
                error="timeout",
                depth=depth, timestamp=now_str())
        except requests.exceptions.RequestException as e:
            return Finding(
                url=url, status=None, final_url=None, redirects=[],
                content_type=None, size=None, title=None,
                error=f"req:{str(e)[:120]}",
                depth=depth, timestamp=now_str())
        except Exception as e:
            return Finding(
                url=url, status=None, final_url=None, redirects=[],
                content_type=None, size=None, title=None,
                error=f"err:{str(e)[:120]}",
                depth=depth, timestamp=now_str())

    def _print_finding(self, f: Finding):
        s   = f.status if f.status is not None else "-"
        col = status_color(f.status)
        ct  = (f.content_type or "").split(";")[0].strip()[:20]
        sz  = human_size(f.size) if f.size is not None else "?"
        ms  = f"{f.response_ms}ms" if f.response_ms is not None else ""
        ttl = clr(f' "{f.title[:45]}"', C.DIM) if f.title else ""
        red = clr(f" ↳{len(f.redirects)}r", C.YELLOW) if f.redirects else ""
        frm = clr(f" [{','.join(f.forms)}]", C.MAGENTA) if f.forms else ""
        srv = clr(f" {f.server[:18]}", C.DIM) if f.server else ""
        tch = clr(f" [{','.join((f.tech or [])[:3])}]", C.BLUE) if f.tech else ""
        wf  = clr(f" 🛡{f.waf}", C.PURPLE) if f.waf else ""
        sec_warn = ""
        if f.sec_weaknesses:
            sec_warn = clr(f" ⚠{len(f.sec_weaknesses)}", C.ORANGE)
        safe_print(
            f"\n  {clr(f'[{s}]', col)} {clr(f.url[:62], C.WHITE)}"
            f" {clr(f'({sz} {ct} {ms})', C.DIM)}"
            f"{red}{ttl}{frm}{srv}{tch}{wf}{sec_warn}")

    def _worker(self):
        cfg = self.cfg
        while not self.stop_evt.is_set():
            try:
                url, depth = self.q.get(timeout=0.5)
            except queue.Empty:
                return

            f = self._fetch(url, depth)

            # Delay
            if cfg.delay > 0:
                jitter = random.uniform(0, cfg.jitter) if cfg.jitter > 0 else 0
                time.sleep(cfg.delay + jitter)

            if f.error == "blocked_by_robots":
                if not cfg.quiet:
                    safe_print("\n  " + clr("[robots]", C.YELLOW) +
                                "  " + clr(url[:60], C.DIM))
            else:
                with self._stats_lock:
                    if f.error:
                        self.total_errors += 1
                    code_key = str(f.status or "-")
                    self.stats_codes[code_key] = \
                        self.stats_codes.get(code_key, 0) + 1

                if self._passes_filters(f):
                    with self._stats_lock:
                        self.total_found += 1
                    if not cfg.quiet:
                        self._print_finding(f)
                    with self._findings_lock:
                        self.findings.append(f)
                        if f.tech:
                            self.tech_seen.update(f.tech)

            # Enqueue discovered links
            if (f.error is None and f.status and
                    200 <= f.status < 400 and
                    f.content_type and "html" in f.content_type.lower() and
                    depth < cfg.max_depth):
                try:
                    # Re-use already fetched html if possible
                    # (avoid double-fetching by storing body in queue item)
                    r2 = self.session.get(
                        url,
                        headers={"User-Agent": pick_ua(cfg.fixed_ua, cfg.rotate_ua),
                                 "Accept": "text/html,*/*"},
                        timeout=cfg.timeout,
                        allow_redirects=cfg.follow_redirects,
                        verify=cfg.verify_tls)
                    if 200 <= r2.status_code < 400:
                        for link in parse_links(url, r2.text or "",
                                                cfg.include_assets):
                            self.enqueue(link, depth + 1)
                except Exception:
                    pass

            self.q.task_done()

    def run(self, seeds: List[str]) -> Dict:
        for u in seeds:
            self.enqueue(u, 0)

        live = LiveStats()
        live.start()

        threads = []
        for _ in range(self.cfg.threads):
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()
            threads.append(t)

        try:
            self.q.join()
        except KeyboardInterrupt:
            self.stop()

        live.stop()
        safe_print("")  # newline after live stats

        for t in threads:
            t.join(timeout=0.2)
        return self._summary()

    def _summary(self) -> Dict:
        return {
            "visited":       len(self.visited),
            "found":         self.total_found,
            "errors":        self.total_errors,
            "stats_codes":   self.stats_codes,
            "tech_seen":     sorted(self.tech_seen),
            "waf_detected":  self.waf_seen,
            "robots_disallow": self.robots.disallow_paths[:50],
            "robots_allow":    self.robots.allow_paths[:20],
            "js_endpoints":  sorted(self.js_endpoints)[:200],
        }
