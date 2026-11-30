"""Expand packed scanner modules into place. Idempotent."""
from __future__ import annotations

import base64
import zlib
from pathlib import Path

_NAMES = ("balance", "extract", "scan", "derive")

def expand() -> None:
    root = Path(__file__).resolve().parent
    for name in _NAMES:
        pack = root / f"_pack_{name}.b64"
        dest = root / f"{name}.py"
        if not pack.exists():
            continue
        raw = zlib.decompress(base64.b64decode("".join(pack.read_text().split())))
        if dest.exists() and dest.read_bytes() == raw:
            continue
        dest.write_bytes(raw)

if __name__ == "__main__":
    expand()
