from __future__ import annotations

from typing import Dict, Optional

from .config import ODirHuntConfig

# ═══════════════════════════════════════════════════════════════════════════
#   SHARED SESSION STATE
#   Mutable globals reassigned at runtime live here so every module sees the
#   current value via qualified access (state.CFG / state.LAST_RESULTS).
# ═══════════════════════════════════════════════════════════════════════════

CFG: ODirHuntConfig           = ODirHuntConfig()
LAST_RESULTS: Optional[Dict]  = None
