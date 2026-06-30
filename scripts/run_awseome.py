#!/usr/bin/env python3
"""Convenience launcher for running AWSEOme from a clone without installing.

The supported way is `pipx install awseome` (or `pip install -e .`) and then the
`awseome` command. This shim just makes `python scripts/run_awseome.py` work.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from awseome.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
