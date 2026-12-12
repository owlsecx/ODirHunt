from __future__ import annotations

from typing import List

from .colour_engine import C, clr

# ═══════════════════════════════════════════════════════════════════════════
#   PROMPT HELPERS
# ═══════════════════════════════════════════════════════════════════════════


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(clr("  [»] ", C.YELLOW) +
                    clr(f"{label}{hint}: ", C.WHITE)).strip()
    except (EOFError, KeyboardInterrupt):
        return default
    return val if val else default


def _prompt_int(label: str, default: int, lo: int = 1, hi: int = 9999) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def _prompt_float(label: str, default: float) -> float:
    raw = _prompt(label, str(default))
    try:
        return max(0.0, float(raw))
    except ValueError:
        return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(clr("  [»] ", C.YELLOW) +
                    clr(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def _prompt_multi(label: str) -> List[str]:
    raw = _prompt(label, "")
    return [x.strip() for x in raw.split(",") if x.strip()]
