#!/usr/bin/env python3
"""MegCRWL — local-first cryptocurrency backup recovery scanner.

    python3 megcrwl.py scan ~/Documents/crypto-backups/
"""

from __future__ import annotations

from megcrwl.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
