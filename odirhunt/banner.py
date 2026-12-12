from __future__ import annotations

from .colour_engine import C, clr
from .identity_constants import AUTHOR, VERSION, WEBSITE

# ═══════════════════════════════════════════════════════════════════════════
#   BANNER
# ═══════════════════════════════════════════════════════════════════════════


def banner():
    print(clr(r"""
  ██████╗ ██████╗ ██╗██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗
 ██╔═══██╗██╔══██╗██║██╔══██╗██║  ██║██║   ██║████╗  ██║╚══██╔══╝
 ██║   ██║██║  ██║██║██████╔╝███████║██║   ██║██╔██╗ ██║   ██║
 ██║   ██║██║  ██║██║██╔══██╗██╔══██║██║   ██║██║╚██╗██║   ██║
 ╚██████╔╝██████╔╝██║██║  ██║██║  ██║╚██████╔╝██║ ╚████║   ██║
  ╚═════╝ ╚═════╝ ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝
""", C.CYAN))
    print(clr(f"  Web Inventory Crawler & Advanced Recon Suite  {VERSION}", C.MAGENTA + C.BOLD))
    print(clr("  Crawl · Fingerprint · JS Endpoints · WAF · Forms · Export", C.WHITE))
    print()
    print(clr("  Developer : ", C.DIM + C.WHITE) + clr(AUTHOR, C.CYAN) +
          clr("   |   Website : ", C.DIM + C.WHITE) + clr(WEBSITE, C.CYAN) +
          clr("   |   ", C.DIM + C.WHITE) + clr(VERSION, C.GOLD))
    print(clr("─" * 66, C.CYAN))
    print()
