from __future__ import annotations

import socket
from typing import Any, Dict

# ═══════════════════════════════════════════════════════════════════════════
#   DNS RECON
# ═══════════════════════════════════════════════════════════════════════════


def dns_recon(hostname: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"hostname": hostname, "records": {}}
    try:
        # A records
        infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
        ips = list({info[4][0] for info in infos})
        if ips:
            result["records"]["A"] = ips
    except Exception:
        pass
    try:
        # AAAA records
        infos6 = socket.getaddrinfo(hostname, None, socket.AF_INET6)
        ips6 = list({info[4][0] for info in infos6})
        if ips6:
            result["records"]["AAAA"] = ips6
    except Exception:
        pass
    return result
