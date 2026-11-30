"""Walk a backup tree and build a report of findings."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, List, Optional

from megcrwl.extract import extract_from_text
from megcrwl.derive import derive_addresses
from megcrwl.models import Finding, Report, AddressHit
from megcrwl.balance import lookup_many


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        try:
            return path.read_text(encoding="latin-1", errors="replace")
        except Exception:
            return ""


def scan_path(
    root: str | Path,
    *,
    offline: bool = False,
    show_secrets: bool = False,
    max_files: int = 5000,
) -> Report:
    root = Path(root)
    findings: List[Finding] = []
    files_scanned = 0
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            if files_scanned >= max_files:
                break
            path = Path(dirpath) / name
            if path.stat().st_size > 2_000_000:
                continue
            text = _read_text(path)
            if not text.strip():
                continue
            files_scanned += 1
            for cand in extract_from_text(text, source=str(path)):
                findings.append(cand)

    # Deduplicate by secret fingerprint
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.kind, f.secret[:32] if f.secret else "")
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    # Derive addresses
    hits: List[AddressHit] = []
    for f in unique:
        for hit in derive_addresses(f):
            hits.append(hit)

    if not offline and hits:
        keys = [(h.chain, getattr(h, "network", "mainnet") or "mainnet", h.address) for h in hits if h.address]
        results = lookup_many(keys)
        for h in hits:
            key = (h.chain, getattr(h, "network", "mainnet") or "mainnet", h.address)
            if key in results:
                r = results[key]
                h.balance = r.get("balance")
                h.balance_unit = r.get("unit")
                if r.get("error"):
                    h.balance_error = r["error"]

    return Report(
        findings=unique if show_secrets else [f.redacted() if hasattr(f, "redacted") else f for f in unique],
        addresses=hits,
        files_scanned=files_scanned,
        offline=offline,
    )
