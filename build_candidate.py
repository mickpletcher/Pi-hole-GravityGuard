#!/usr/bin/env python3
"""Compatibility launcher. Prefer python3 -m gravityguard.build_candidate."""
from gravityguard.build_candidate import main

if __name__ == "__main__":
    raise SystemExit(main(prog=None))
