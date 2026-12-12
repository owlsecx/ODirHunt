from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from .colour_engine import C, _PRINT_LOCK, clr

# ═══════════════════════════════════════════════════════════════════════════
#   PRINT HELPERS
# ═══════════════════════════════════════════════════════════════════════════


def safe_print(msg: str):
    with _PRINT_LOCK:
        print(msg, flush=True)


def ok(msg: str):
    safe_print("  " + clr("[✔]", C.GREEN) + "  " + clr(msg, C.WHITE))


def err(msg: str):
    safe_print("  " + clr("[✘]", C.RED) + "  " + clr(msg, C.RED))


def warn(msg: str):
    safe_print("  " + clr("[!]", C.ORANGE) + "  " + clr(msg, C.YELLOW))


def nfo(msg: str):
    safe_print("  " + clr("[*]", C.CYAN) + "  " + clr(msg, C.DIM + C.WHITE))


def dbg(msg: str):
    safe_print("  " + clr("[~]", C.DIM) + "  " + clr(msg, C.DIM))


def section(title: str):
    safe_print("")
    safe_print(clr("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: Any, width: int = 24, val_color: str = None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    safe_print("  " + clr("│", C.YELLOW) + "  " +
               clr(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
               clr(str(val), vc))


def print_header(title: str):
    safe_print("")
    safe_print(clr("─" * 66, C.CYAN))
    safe_print(clr("  " + title, C.BOLD + C.CYAN))
    safe_print(clr("─" * 66, C.CYAN))


def hr():
    safe_print(clr("─" * 66, C.DIM + C.CYAN))


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def human_size(b: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if b < 1024:
            return f"{b:.1f}{unit}"
        b /= 1024
    return f"{b:.1f}TB"


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    input(clr("\n  [↩] Press Enter to continue...", C.YELLOW))
