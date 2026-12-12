from __future__ import annotations

from typing import Dict, List, Optional

# ═══════════════════════════════════════════════════════════════════════════
#   WAF DETECTOR
# ═══════════════════════════════════════════════════════════════════════════

_WAF_SIGNATURES: Dict[str, List[str]] = {
    "Cloudflare":       ["cf-ray", "cf-cache-status", "cloudflare"],
    "AWS WAF":          ["awswaf", "x-amzn-requestid", "x-amzn-trace-id"],
    "Akamai":           ["akamai", "x-check-cacheable", "akamai-grn"],
    "Imperva/Incapsula": ["incap_ses", "visid_incap", "x-iinfo", "x-cdn=incapsula"],
    "Sucuri":           ["x-sucuri-id", "x-sucuri-cache", "sucuri"],
    "Barracuda":        ["barra_counter_session", "barracuda"],
    "F5 BIG-IP ASM":    ["ts", "x-waf-status", "bigip"],
    "ModSecurity":      ["mod_security", "modsecurity", "x-mod-security"],
    "Wordfence":        ["wordfence"],
    "Fastly":           ["fastly", "x-fastly-request-id"],
    "Azure CDN/WAF":    ["x-ms-request-id", "x-azure-ref", "x-azure-requestchainid"],
    "DDoS-Guard":       ["ddos-guard", "ddosg"],
    "Alibaba Cloud":    ["alibaba", "eagleeye-traceid"],
    "Yandex":           ["x-yandex-queue-timeout", "ycookie"],
    "Google Cloud Armor":["via: 1.1 google", "x-goog-"],
}


def detect_waf(headers: dict, html: str = "", status: int = 200) -> Optional[str]:
    h_lower = {k.lower(): v.lower() for k, v in headers.items()}
    content = (html or "").lower()
    all_hdrs = " ".join(f"{k}: {v}" for k, v in h_lower.items())

    for waf, sigs in _WAF_SIGNATURES.items():
        if any(sig in all_hdrs or sig in content for sig in sigs):
            return waf

    # Behaviour-based hints
    if status in (406, 501):
        return "Unknown WAF (challenge status)"
    if "access denied" in content and "security" in content:
        return "Unknown WAF (access denied page)"

    return None
