"""MegCRWL — local-first cryptocurrency backup recovery scanner."""

from __future__ import annotations

try:
    from megcrwl._expand import expand
    expand()
except Exception:
    pass

__version__ = "1.0.0"
