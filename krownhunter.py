#!/usr/bin/env python3
"""Single-file entry point: ``python krownhunter.py <target> [options]``.

This is a thin shim around the ``krownhunter`` package so the tool can be
run straight from a clone without installing anything. Equivalent:
``python -m krownhunter <target> [options]``.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from krownhunter.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
