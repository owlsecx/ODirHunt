from __future__ import annotations

import threading
import time

from .colour_engine import C, _PRINT_LOCK, clr

# ═══════════════════════════════════════════════════════════════════════════
#   LIVE STATS DISPLAY
# ═══════════════════════════════════════════════════════════════════════════


class LiveStats:
    def __init__(self):
        self._lock       = threading.Lock()
        self.visited     = 0
        self.found       = 0
        self.errors      = 0
        self.queue_size  = 0
        self.last_url    = ""
        self.start_time  = time.time()
        self._stop       = threading.Event()
        self._thread     = threading.Thread(
            target=self._loop, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=1)

    def update(self, visited: int = 0, found: int = 0,
               errors: int = 0, q: int = 0, url: str = ""):
        with self._lock:
            self.visited    += visited
            self.found      += found
            self.errors     += errors
            self.queue_size  = q
            if url:
                self.last_url = url

    def _loop(self):
        while not self._stop.is_set():
            elapsed = time.time() - self.start_time
            rate    = self.visited / max(elapsed, 1)
            with self._lock:
                v, f, e, q = (self.visited, self.found,
                               self.errors, self.queue_size)
            line = (clr("  ├─ ", C.DIM) +
                    clr(f"Visited:{v} ", C.CYAN) +
                    clr(f"Found:{f} ", C.GREEN) +
                    clr(f"Errors:{e} ", C.RED if e else C.DIM) +
                    clr(f"Queue:{q} ", C.YELLOW) +
                    clr(f"Rate:{rate:.1f}/s ", C.MAGENTA) +
                    clr(f"Elapsed:{elapsed:.0f}s", C.DIM))
            with _PRINT_LOCK:
                print(f"\r{line:<120}", end="", flush=True)
            time.sleep(1.5)
