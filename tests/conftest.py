import os
import sys

# cpyte is on the compiler's source path (injected via PYTHONPATH when using
# the compiler venv).  Make the compiler source reachable as a fallback.
_WEW = os.environ.get("WEW_SOURCE")
if _WEW and _WEW not in sys.path:
    sys.path.insert(0, _WEW)
