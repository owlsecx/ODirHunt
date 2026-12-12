from __future__ import annotations

import re
from typing import List, Set, Tuple

# ═══════════════════════════════════════════════════════════════════════════
#   TECHNOLOGY FINGERPRINTING — Extended
# ═══════════════════════════════════════════════════════════════════════════

_TECH_PATTERNS: List[Tuple[str, str]] = [
    # Servers
    ("nginx",              "Nginx"),
    ("apache",             "Apache"),
    ("iis",                "Microsoft IIS"),
    ("litespeed",          "LiteSpeed"),
    ("caddy",              "Caddy"),
    ("openresty",          "OpenResty"),
    ("gunicorn",           "Gunicorn"),
    ("uvicorn",            "Uvicorn"),
    ("kestrel",            "Kestrel (ASP.NET Core)"),
    # CDN / Security
    ("cloudflare",         "Cloudflare"),
    ("akamai",             "Akamai"),
    ("fastly",             "Fastly"),
    ("sucuri",             "Sucuri WAF"),
    ("incapsula",          "Imperva/Incapsula"),
    ("cloudfront",         "AWS CloudFront"),
    # Languages / Frameworks
    ("php",                "PHP"),
    ("asp.net",            "ASP.NET"),
    ("express",            "Express.js"),
    ("next.js",            "Next.js"),
    ("nuxt",               "Nuxt.js"),
    ("laravel",            "Laravel"),
    ("django",             "Django"),
    ("flask",              "Flask"),
    ("rails",              "Ruby on Rails"),
    ("spring",             "Spring"),
    ("struts",             "Apache Struts"),
    ("gin",                "Gin (Go)"),
    ("fiber",              "Fiber (Go)"),
    # Frontend
    ("react",              "React"),
    ("vue",                "Vue.js"),
    ("angular",            "Angular"),
    ("svelte",             "Svelte"),
    ("jquery",             "jQuery"),
    ("bootstrap",          "Bootstrap"),
    ("tailwind",           "Tailwind CSS"),
    ("bulma",              "Bulma"),
    ("foundation",         "Foundation"),
    ("htmx",               "HTMX"),
    # CMS
    ("wp-content",         "WordPress"),
    ("wp-includes",        "WordPress"),
    ("drupal",             "Drupal"),
    ("joomla",             "Joomla"),
    ("magento",            "Magento"),
    ("shopify",            "Shopify"),
    ("wix",                "Wix"),
    ("squarespace",        "Squarespace"),
    ("ghost",              "Ghost CMS"),
    ("typo3",              "TYPO3"),
    ("prestashop",         "PrestaShop"),
    ("opencart",           "OpenCart"),
    ("woocommerce",        "WooCommerce"),
    # Analytics / Trackers
    ("google-analytics",   "Google Analytics"),
    ("gtag",               "Google Tag Manager"),
    ("hotjar",             "Hotjar"),
    ("segment.io",         "Segment"),
    ("intercom",           "Intercom"),
    ("hubspot",            "HubSpot"),
    ("salesforce",         "Salesforce"),
    # Auth
    ("auth0",              "Auth0"),
    ("okta",               "Okta"),
    ("firebase",           "Firebase"),
    ("supabase",           "Supabase"),
    # Payment
    ("stripe",             "Stripe"),
    ("paypal",             "PayPal"),
    ("braintree",          "Braintree"),
    # JS Frameworks / Build
    ("webpack",            "Webpack"),
    ("vite",               "Vite"),
    ("parcel",             "Parcel"),
    # APIs
    ("graphql",            "GraphQL"),
    ("swagger",            "Swagger/OpenAPI"),
    ("apollo",             "Apollo (GraphQL)"),
    # DB indicators
    ("phpmyadmin",         "phpMyAdmin"),
    ("adminer",            "Adminer"),
]


def detect_tech(html: str, headers: dict) -> List[str]:
    tech: Set[str] = set()
    h   = {k.lower(): v.lower() for k, v in headers.items()}
    hl  = (html or "").lower()

    # Server header patterns
    srv = h.get("server", "")
    pw  = h.get("x-powered-by", "")
    via = h.get("via", "")
    combined_hdrs = srv + " " + pw + " " + via

    for pattern, label in _TECH_PATTERNS:
        if pattern in combined_hdrs or pattern in hl:
            tech.add(label)

    # Cookie-based hints
    cookie = h.get("set-cookie", "")
    if "phpsessid" in cookie:   tech.add("PHP")
    if "jsessionid" in cookie:  tech.add("Java/Tomcat")
    if "wp-settings" in cookie: tech.add("WordPress")
    if "csrftoken" in cookie:   tech.add("Django")
    if "laravel_session" in cookie: tech.add("Laravel")
    if "rack.session" in cookie:    tech.add("Ruby on Rails")

    # Generator meta tag
    gen_m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
                      html or "", re.I)
    if gen_m:
        gen_val = gen_m.group(1).lower()
        if "wordpress" in gen_val: tech.add("WordPress")
        if "drupal"    in gen_val: tech.add("Drupal")
        if "joomla"    in gen_val: tech.add("Joomla")
        if "ghost"     in gen_val: tech.add("Ghost CMS")

    return sorted(tech)
