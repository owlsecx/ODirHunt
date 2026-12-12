from __future__ import annotations

import re
from typing import Any, Dict

# ═══════════════════════════════════════════════════════════════════════════
#   SECURITY HEADER ANALYSIS
# ═══════════════════════════════════════════════════════════════════════════

_SECURITY_HEADERS = {
    "content-security-policy":        "CSP",
    "x-frame-options":                "X-Frame-Options",
    "strict-transport-security":      "HSTS",
    "x-content-type-options":         "X-Content-Type-Options",
    "referrer-policy":                "Referrer-Policy",
    "permissions-policy":             "Permissions-Policy",
    "x-xss-protection":               "X-XSS-Protection",
    "access-control-allow-origin":    "CORS",
    "cross-origin-opener-policy":     "COOP",
    "cross-origin-resource-policy":   "CORP",
    "cross-origin-embedder-policy":   "COEP",
    "expect-ct":                      "Expect-CT",
}


def analyze_security_headers(headers: dict) -> Dict[str, Any]:
    h = {k.lower(): v for k, v in headers.items()}
    present   = {}
    missing   = []
    weaknesses = []

    for raw_key, label in _SECURITY_HEADERS.items():
        val = h.get(raw_key, "")
        if val:
            present[label] = val[:200]
        else:
            missing.append(label)

    # HSTS checks
    hsts = h.get("strict-transport-security", "")
    if hsts:
        if "includesubdomains" not in hsts.lower():
            weaknesses.append("HSTS: missing includeSubDomains")
        if "preload" not in hsts.lower():
            weaknesses.append("HSTS: missing preload")
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        if m and int(m.group(1)) < 15552000:
            weaknesses.append("HSTS: max-age < 180 days")

    # CSP checks
    csp = h.get("content-security-policy", "")
    if csp:
        if "unsafe-inline" in csp:
            weaknesses.append("CSP: unsafe-inline present")
        if "unsafe-eval" in csp:
            weaknesses.append("CSP: unsafe-eval present")
        if "*" in csp:
            weaknesses.append("CSP: wildcard (*) present")
    else:
        weaknesses.append("CSP: missing entirely")

    return {
        "server":      h.get("server", ""),
        "powered_by":  h.get("x-powered-by", ""),
        "present":     present,
        "missing":     missing,
        "weaknesses":  weaknesses,
        "score":       len(present),
    }
