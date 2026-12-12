from __future__ import annotations

import signal
import sys

from .cli_mode import _cli_mode
from .colour_engine import C, clr
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════════════════
#   ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════


def main() -> None:
    signal.signal(
        signal.SIGINT,
        lambda s, f: (
            print(clr("\n\n  [!]", C.ORANGE) +
                  clr(" Interrupted — owlsec.org  🦉\n", C.YELLOW)),
            sys.exit(0)
        )
    )
    if len(sys.argv) > 1:
        _cli_mode(sys.argv[1:])
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(clr("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
        except SystemExit:
            pass
        except Exception as exc:
            print(clr(f"\n  [✘] Fatal error: {exc}", C.RED))
            import traceback
            traceback.print_exc()
            sys.exit(1)


if __name__ == "__main__":
    main()
