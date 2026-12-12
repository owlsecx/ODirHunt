from __future__ import annotations

import socket
import ssl
from datetime import datetime
from typing import Any, Dict

# ═══════════════════════════════════════════════════════════════════════════
#   SSL / TLS INSPECTOR
# ═══════════════════════════════════════════════════════════════════════════


def ssl_inspect(hostname: str, port: int = 443) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            socket.create_connection((hostname, port), timeout=8),
            server_hostname=hostname
        ) as ssock:
            cert      = ssock.getpeercert()
            cipher    = ssock.cipher()
            version   = ssock.version()
            result["tls_version"]  = version
            result["cipher_suite"] = cipher[0] if cipher else "?"
            result["cipher_bits"]  = cipher[2] if cipher and len(cipher) > 2 else 0

            # Subject / Issuer
            subj = dict(x[0] for x in cert.get("subject", []))
            issuer = dict(x[0] for x in cert.get("issuer", []))
            result["subject_cn"]  = subj.get("commonName", "")
            result["issuer_o"]    = issuer.get("organizationName", "")
            result["issuer_cn"]   = issuer.get("commonName", "")

            # Dates
            not_before = cert.get("notBefore", "")
            not_after  = cert.get("notAfter",  "")
            result["not_before"]  = not_before
            result["not_after"]   = not_after

            # SANs
            sans = []
            for typ, val in cert.get("subjectAltName", []):
                if typ == "DNS":
                    sans.append(val)
            result["sans"] = sans[:50]

            # Days remaining
            try:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                delta = (exp - datetime.utcnow()).days
                result["days_remaining"] = delta
                result["expired"]        = delta <= 0
            except Exception:
                result["days_remaining"] = None
                result["expired"]        = None

            # Weak cipher warning
            weak_ciphers = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT"]
            result["weak_cipher"] = any(w in (cipher[0] or "") for w in weak_ciphers)
    except ssl.SSLError as e:
        result["error"] = f"SSL error: {e}"
    except Exception as e:
        result["error"] = str(e)
    return result
