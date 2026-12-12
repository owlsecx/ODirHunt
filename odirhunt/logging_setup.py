from __future__ import annotations

import logging

# ═══════════════════════════════════════════════════════════════════════════
#   LOGGING
# ═══════════════════════════════════════════════════════════════════════════

_log = logging.getLogger("odirhunt")
logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[logging.NullHandler()])
