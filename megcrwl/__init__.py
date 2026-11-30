"""MegCRWL — local-first cryptocurrency backup recovery scanner."""

__version__ = "1.0.0"

def _ensure_modules():
    from pathlib import Path
    root = Path(__file__).resolve().parent
    needed = ("balance", "extract", "scan", "derive")
    if all((root / f"{n}.py").exists() for n in needed):
        return
    try:
        from megcrwl._expand import expand
        expand()
    except Exception:
        pass

_ensure_modules()
