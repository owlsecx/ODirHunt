from __future__ import annotations

from typing import Dict, List, Optional, Set

# ═══════════════════════════════════════════════════════════════════════════
#   CONFIG
# ═══════════════════════════════════════════════════════════════════════════


class ODirHuntConfig:
    def __init__(self):
        # Target
        self.target:              str   = ""
        # Crawl
        self.threads:             int   = 20
        self.max_pages:           int   = 2000
        self.max_depth:           int   = 2
        self.delay:               float = 0.0
        self.jitter:              float = 0.0
        self.timeout:             int   = 10
        # Network
        self.verify_tls:          bool  = True
        self.follow_redirects:    bool  = True
        self.rotate_ua:           bool  = True
        self.fixed_ua:            Optional[str] = None
        self.extra_headers:       Dict[str, str] = {}
        self.proxy:               Optional[str] = None
        # Discovery
        self.use_sitemap:         bool  = True
        self.respect_robots:      bool  = True
        self.skip_binary_ext:     bool  = True
        self.include_assets:      bool  = False
        # Features
        self.detect_tech_flag:    bool  = True
        self.detect_waf_flag:     bool  = True
        self.analyze_sec_headers: bool  = True
        self.extract_forms:       bool  = True
        self.extract_comments:    bool  = False
        self.js_hunt_flag:        bool  = False
        self.secret_hunt:         bool  = True
        self.param_mine:          bool  = True
        self.allow_private:       bool  = False
        self.quiet:               bool  = False
        # Filters
        self.codes:               Optional[Set[int]]  = None
        self.allow_types:         Optional[List[str]] = None
        self.exclude_patterns:    List[str]            = []
        self.include_patterns:    List[str]            = []
        self.min_size:            Optional[int]       = None
        self.max_size:            Optional[int]       = None
        self.title_contains:      Optional[str]       = None
        # Output
        self.output_dir:          str   = "odirhunt_results"
        self.save_jsonl:          bool  = True
        self.save_csv:            bool  = True
        self.save_txt:            bool  = True
        self.save_json:           bool  = True
        self.save_html:           bool  = True
        self.verbose_output:      bool  = False


# ═══════════════════════════════════════════════════════════════════════════
#   STATUS CODE PARSER
# ═══════════════════════════════════════════════════════════════════════════

def _parse_codes_str(s: str) -> Optional[Set[int]]:
    out: Set[int] = set()
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                for x in range(int(a.strip()), int(b.strip()) + 1):
                    out.add(x)
            except Exception:
                pass
        else:
            try:
                out.add(int(part))
            except Exception:
                pass
    return out or None
