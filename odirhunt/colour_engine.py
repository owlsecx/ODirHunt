from __future__ import annotations

import os
import re
import sys
import threading
from typing import Any

# ═══════════════════════════════════════════════════════════════════════════
#   LOCKS
# ═══════════════════════════════════════════════════════════════════════════

_PRINT_LOCK   = threading.Lock()
_COUNTER_LOCK = threading.Lock()

# ═══════════════════════════════════════════════════════════════════════════
#   COLOR ENGINE
# ═══════════════════════════════════════════════════════════════════════════


class C:
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    CYAN     = "\033[96m"
    WHITE    = "\033[97m"
    BOLD     = "\033[1m"
    RESET    = "\033[0m"
    MAGENTA  = "\033[95m"
    BLUE     = "\033[94m"
    DIM      = "\033[2m"
    ORANGE   = "\033[38;5;208m"
    PURPLE   = "\033[38;5;135m"
    TEAL     = "\033[38;5;51m"
    PINK     = "\033[38;5;213m"
    GOLD     = "\033[38;5;220m"
    LIME     = "\033[38;5;154m"

    # Disable colors (e.g., pipe to file)
    NO_COLOR = os.environ.get("NO_COLOR", "")

    @classmethod
    def strip(cls) -> bool:
        return bool(cls.NO_COLOR) or not sys.stdout.isatty()


def clr(text: Any, code: str) -> str:
    if C.strip():
        return str(text)
    return code + str(text) + C.RESET


def strip_ansi(s: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', s)
