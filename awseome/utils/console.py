"""Terminal output helpers: ANSI color with graceful degradation.

Color is enabled only when writing to a TTY, NO_COLOR is unset, and (on
Windows) virtual-terminal processing can be turned on. Everything funnels
through one module so disabling color is a single switch.
"""

from __future__ import annotations

import os
import sys

_ENABLED = False


def _supports_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if sys.platform == "win32":
        # Best-effort: this enables ANSI on modern Windows terminals.
        os.system("")
    return True


def init(force_disable: bool = False) -> None:
    global _ENABLED
    _ENABLED = (not force_disable) and _supports_color(sys.stdout)


_CODES = {
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
    "cyan": "36",
    "grey": "90",
    "bold": "1",
}


def colorize(text: str, *styles: str) -> str:
    if not _ENABLED or not styles:
        return text
    codes = ";".join(_CODES[s] for s in styles if s in _CODES)
    if not codes:
        return text
    return f"\033[{codes}m{text}\033[0m"
