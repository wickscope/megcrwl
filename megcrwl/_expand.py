"""Expand packed scanner modules into place. Idempotent."""
from __future__ import annotations

import base64
import json
import zlib
from pathlib import Path

# zlib+base64 of balance.py, extract.py, scan.py, derive.py
_PAYLOAD = ""

def expand() -> None:
    root = Path(__file__).resolve().parent
    if not _PAYLOAD:
        return
    data = json.loads(_PAYLOAD)
    for name, blob in data.items():
        path = root / f"{name}.py"
        raw = zlib.decompress(base64.b64decode(blob))
        if path.exists() and path.read_bytes() == raw:
            continue
        path.write_bytes(raw)

if __name__ == "__main__":
    expand()
