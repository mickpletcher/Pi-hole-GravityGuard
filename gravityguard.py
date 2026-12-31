#!/usr/bin/env python3
"""Compatibility launcher. Prefer python3 -m gravityguard."""
from gravityguard.core import main

if __name__ == "__main__":
    raise SystemExit(main(prog=None))
