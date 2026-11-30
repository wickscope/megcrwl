"""Expand packed scanner modules into place. Idempotent."""
from __future__ import annotations

import base64
import zlib
from pathlib import Path

_NAMES = ("balance", "extract", "scan", "derive")


def expand() -> None:
    root = Path(__file__).resolve().parent
    for name in _NAMES:
        dest = root / f"{name}.py"
        parts = sorted(root.glob(f"_pack_{name}_*.b64"))
        if parts:
            blob = "".join("".join(p.read_text().split()) for p in parts)
        else:
            pack = root / f"_pack_{name}.b64"
            if not pack.exists():
                continue
            blob = "".join(pack.read_text().split())
        try:
            raw = zlib.decompress(base64.b64decode(blob))
        except Exception:
            continue
        if dest.exists() and dest.read_bytes() == raw:
            continue
        dest.write_bytes(raw)


if __name__ == "__main__":
    expand()
