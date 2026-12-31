#!/usr/bin/env python3
"""Compatibility launcher. Prefer python3 -m gravityguard.collect_history."""
from gravityguard.collect_history import main

if __name__ == "__main__":
    raise SystemExit(main(prog=None))
