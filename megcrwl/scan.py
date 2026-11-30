"""Walk a backup tree and build a report of findings."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from megcrwl.extract import extract_candidates
from megcrwl.derive import (
    addresses_from_mnemonic,
    addresses_from_xkey,
    addresses_from_secp256k1,
    addresses_from_electrum,
    fingerprint,
    redact,
)
from megcrwl.models import Finding, Report, AddressHit, ScanStats, SourceRef
from megcrwl.balance import lookup_many


def _as_text(raw: bytes) -> str | None:
    for enc in ("utf-8", "latin-1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return None


def _should_scan(path: Path) -> bool:
    if not path.is_file():
        return False
    if path.stat().st_size > 2_000_000:
        return False
    return True


def scan_path(
    root: str | Path,
    *,
    offline: bool = True,
    address_count: int = 3,
    deep: bool = False,
    balance_limit: int = 50,
) -> Report:
    root = Path(root)
    files: list[tuple[str, str]] = []
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            path = Path(dirpath) / name
            if not _should_scan(path):
                continue
            text = _as_text(path.read_bytes())
            if text is None or not text.strip():
                continue
            files.append((str(path), text))
    return scan_files(files, offline=offline, address_count=address_count, deep=deep, balance_limit=balance_limit)


def scan_files(
    files: list[tuple[str, str]],
    *,
    offline: bool = True,
    address_count: int = 3,
    deep: bool = False,
    balance_limit: int = 50,
) -> Report:
    findings: list[Finding] = []
    stats = ScanStats(files=len(files))
    for source, text in files:
        for cand in extract_candidates(text, source=source):
            f = _candidate_to_finding(cand, source, address_count=address_count, deep=deep)
            if f:
                findings.append(f)
                stats.candidates += 1

    seen: set[str] = set()
    unique: list[Finding] = []
    for f in findings:
        fp = f.fingerprint or (f.kind + (f.secret or "")[:40])
        if fp in seen:
            continue
        seen.add(fp)
        unique.append(f)

    if not offline:
        _attach_balances(unique, limit=balance_limit, warnings=[])

    return Report(findings=unique, stats=stats, offline=offline)


def _candidate_to_finding(candidate: Any, name: str, *, address_count: int, deep: bool) -> Finding | None:
    kind = getattr(candidate, "kind", None) or getattr(candidate, "type", "unknown")
    secret = getattr(candidate, "secret", None) or getattr(candidate, "value", "")
    if not secret:
        return None
    hits: list[AddressHit] = []
    try:
        if kind in ("bip39", "mnemonic"):
            hits = addresses_from_mnemonic(secret, count=address_count)
        elif kind in ("xprv", "xpub", "yprv", "zprv", "xkey"):
            hits = addresses_from_xkey(secret, count=address_count)
        elif kind in ("wif", "hex", "priv"):
            hits = addresses_from_secp256k1(secret, count=address_count)
        elif kind in ("electrum",):
            hits = addresses_from_electrum(secret, count=address_count)
    except Exception:
        hits = []
    return Finding(
        kind=kind,
        secret=secret,
        source=SourceRef(path=name, line=getattr(candidate, "line", None)),
        addresses=hits,
        fingerprint=fingerprint(secret) if secret else None,
    )


def _attach_balances(findings: list[Finding], *, limit: int, warnings: list[str]) -> None:
    keys = []
    for f in findings:
        for h in (f.addresses or []):
            if h.address:
                keys.append((h.chain or "bitcoin", getattr(h, "network", "mainnet") or "mainnet", h.address))
    keys = keys[:limit]
    if not keys:
        return
    try:
        results = lookup_many(keys)
        for f in findings:
            for h in (f.addresses or []):
                key = (h.chain or "bitcoin", getattr(h, "network", "mainnet") or "mainnet", h.address)
                if key in results:
                    r = results[key]
                    h.balance = r.get("balance")
                    h.balance_unit = r.get("unit")
    except Exception as e:
        warnings.append(str(e)[:120])
