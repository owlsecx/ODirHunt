from __future__ import annotations

# The crawler needs `requests`; HTML parsing is nicer with
# `beautifulsoup4` but falls back to regex when it is absent. Both
# imports are optional and guarded so the rest of the suite (offline
# sandbox, helpers) still imports without them.

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    HAVE_REQUESTS = True
except ImportError:
    requests = None
    HTTPAdapter = None
    Retry = None
    HAVE_REQUESTS = False

try:
    from bs4 import BeautifulSoup
    HAVE_BS4 = True
except ImportError:
    BeautifulSoup = None
    HAVE_BS4 = False
