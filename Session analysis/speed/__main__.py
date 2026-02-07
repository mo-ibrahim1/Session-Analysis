from __future__ import annotations

import os
import sys

if __package__ in (None, ""):
    # Allow `python path\to\speed\__main__.py` to run in addition to `python -m speed`.
    _pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _pkg_root not in sys.path:
        sys.path.insert(0, _pkg_root)
    from speed.gui import main
else:
    from .gui import main

if __name__ == "__main__":
    raise SystemExit(main())
