"""Walk a backup tree, or an in-memory file set, and build a deduplicated report."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

from megcrwl import __version__
from megcrwl.balance import lookup_many
from megcrwl.derive import (
    WALLET_HINTS,
    addresses_from_electrum,
    addresses_from_mnemonic,
    addresses_from_secp256k1,
    addresses_from_xkey,
    checksum_eth,
    fingerprint,
    redact,
    xkey_identity,
)
from megcrwl.extract import extract_candidates
from megcrwl.models import AddressHit, Finding, Report, ScanStats, SourceRef

SCAN_EXTENSIONS = {
    ".txt", ".json", ".csv", ".log", ".bak", ".backup", ".old", ".orig",
    ".wallet", ".keystore", ".seed", ".priv", ".key", ".keys", ".dat",
    ".dump", ".dmp", ".text", ".tsv",
}
NAME_HINTS = ("backup", "wallet", "seed", "mnemonic", "keystore", "private")
HINT_EXTENSIONS = SCAN_EXTENSIONS | {".md", ".html", ".htm", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".xml", ""}
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", ".next",
    "proc", "sys", "dev", ".cache",
}
ASCII_RUN = re.compile(rb"[\x20-\x7e]{12,}")
UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){12,}")


def scan_path(
    root: str | Path,
    *,
    balances: bool = False,
    address_count: int = 3,
    deep: bool = False,
    max_file_mb: float = 8.0,
    max_files: int = 20000,
    balance_limit: int = 48,
) -> Report:
    path = Path(root).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Path not found: {path}")
    files: list[tuple[str, str]] = []
    stats = ScanStats()
    warnings: list[str] = []
    max_bytes = int(max_file_mb * 1024 * 1024)
    if path.is_file():
        targets = [path]
    else:
        targets = []
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS and not name.startswith(".")]
            for name in filenames:
                targets.append(Path(dirpath) / name)
                if len(targets) >= max_files:
                    warnings.append(f"Stopped after {max_files} files.")
                    break
            if len(targets) >= max_files:
                break
    for file_path in targets:
        stats.files_seen += 1
        if not _should_scan(file_path):
            stats.files_skipped += 1
            continue
        try:
            size = file_path.stat().st_size
        except OSError:
            stats.files_skipped += 1
            continue
        if size > max_bytes:
            stats.files_skipped += 1
            warnings.append(f"Skipped {file_path} ({size} bytes exceeds limit).")
            continue
        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            stats.files_skipped += 1
            warnings.append(f"Unreadable {file_path}: {exc}")
            continue
        text = _as_text(raw)
        if text is None:
            stats.files_skipped += 1
            continue
        stats.files_scanned += 1
        stats.bytes_scanned += len(raw)
        files.append((str(file_path), text))
    report = scan_files(
        files,
        root=str(path),
        balances=balances,
        address_count=address_count,
        deep=deep,
        balance_limit=balance_limit,
        stats=stats,
        warnings=warnings,
    )
    return report


def scan_files(
    files: list[tuple[str, str]],
    *,
    root: str = "memory",
    balances: bool = False,
    address_count: int = 3,
    deep: bool = False,
    balance_limit: int = 48,
    stats: ScanStats | None = None,
    warnings: list[str] | None = None,
) -> Report:
    stats = stats or ScanStats(files_seen=len(files), files_scanned=len(files))
    warnings = list(warnings or [])
    merged: dict[str, Finding] = {}
    duplicates = 0
    candidates = 0
    for name, text in files:
        for candidate in extract_candidates(text):
            candidates += 1
            built = _candidate_to_finding(candidate, name, address_count=address_count, deep=deep)
            if built is None:
                continue
            existing = merged.get(built.id)
            if existing is None:
                merged[built.id] = built
                continue
            duplicates += 1
            _merge(existing, built)
    findings = list(merged.values())
    _drop_watched_duplicates(findings)
    if balances and findings:
        _attach_balances(findings, limit=balance_limit, warnings=warnings)
        balance_state = "checked"
    else:
        balance_state = "off"
    findings.sort(key=_sort_key)
    stats.candidates = candidates
    stats.findings = len(findings)
    stats.duplicates_collapsed = duplicates
    return Report(
        root=root,
        stats=stats,
        findings=findings,
        warnings=warnings,
        balances=balance_state,
        version=__version__,
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _should_scan(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith("."):
        return False
    ext = path.suffix.lower()
    if ext in SCAN_EXTENSIONS:
        return True
    if any(hint in name for hint in NAME_HINTS) and ext in HINT_EXTENSIONS:
        return True
    return False


def _as_text(raw: bytes) -> str | None:
    if not raw:
        return ""
    if b"\x00" not in raw[:8192]:
        return raw.decode("utf-8", errors="replace")
    parts = [match.decode("ascii") for match in ASCII_RUN.findall(raw)]
    parts.extend(match.decode("utf-16le", errors="ignore") for match in UTF16_RUN.findall(raw))
    if not parts:
        return None
    return "\n".join(parts)[:2_000_000]


def _candidate_to_finding(candidate, name: str, *, address_count: int, deep: bool) -> Finding | None:
    kind = candidate.kind
    extra = candidate.extra
    source = SourceRef(file=name, line=candidate.line or _guess_line(name, candidate.secret))
    if kind == "wif":
        hits = addresses_from_secp256k1(
            bytes.fromhex(extra["priv_hex"]),
            compressed=bool(extra["compressed"]),
            network=extra.get("network") or "mainnet",
            path="wif",
        )
        return _make(
            "wif",
            extra["priv_hex"],
            candidate.secret,
            [source],
            hits,
            [WALLET_HINTS["wif"], WALLET_HINTS["eip55"]] if extra.get("network") == "mainnet" else [WALLET_HINTS["wif"]],
            ["Uncompressed WIF can only form a legacy P2PKH address." if not extra["compressed"] else "Compressed WIF checked as P2PKH, nested SegWit, native SegWit, and Taproot."],
            fingerprint(b"secp256k1", bytes.fromhex(extra["priv_hex"])),
        )
    if kind == "mini":
        hits = addresses_from_secp256k1(
            bytes.fromhex(extra["priv_hex"]),
            compressed=False,
            path="mini",
            formats=("p2pkh",),
            include_eth=True,
        )
        hits.extend(
            addresses_from_secp256k1(
                bytes.fromhex(extra["priv_hex"]),
                compressed=True,
                path="mini",
                formats=("p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"),
                include_eth=False,
            )
        )
        # The uncompressed call already added ETH. Drop duplicate ETH from nowhere.
        return _make(
            "mini",
            extra["priv_hex"],
            candidate.secret,
            [source],
            _unique_hits(hits),
            [WALLET_HINTS["mini"], WALLET_HINTS["eip55"]],
            ["Mini keys historically pay to the uncompressed P2PKH address. Compressed scripts are included because some importers recompress the key."],
            fingerprint(b"secp256k1", bytes.fromhex(extra["priv_hex"])),
        )
    if kind == "eth_key":
        raw = bytes.fromhex(extra["priv_hex"])
        hits = addresses_from_secp256k1(raw, compressed=True, path="hex", include_eth=True)
        return _make(
            "eth_key",
            extra["priv_hex"],
            candidate.secret,
            [source],
            hits,
            [WALLET_HINTS["eip55"], WALLET_HINTS["p2pkh"], WALLET_HINTS["p2wpkh"]],
            ["32-byte secp256k1 scalar. Checked as an Ethereum account and as Bitcoin P2PKH, nested SegWit, native SegWit, and Taproot."],
            fingerprint(b"secp256k1", raw),
        )
    if kind == "sol_keypair":
        address = extra.get("address") or ""
        seed = extra.get("seed_hex") or ""
        hits = [AddressHit("solana", "mainnet", "ed25519", "ed25519", address)] if address else []
        return _make(
            "sol_keypair",
            seed,
            candidate.secret if extra.get("encoding") != "json-array" else seed,
            [source],
            hits,
            [WALLET_HINTS["ed25519"]],
            ["Ed25519 secret key. Solana only — this curve is not a Bitcoin or Ethereum key."],
            fingerprint(b"ed25519", bytes.fromhex(seed)),
        )
    if kind == "bip39":
        hits, wallets, notes = addresses_from_mnemonic(
            candidate.secret,
            list(extra.get("passphrases") or []),
            count=address_count,
            deep=deep,
        )
        return _make(
            "bip39",
            candidate.secret,
            candidate.secret,
            [source],
            hits,
            wallets,
            notes,
            fingerprint(b"bip39", candidate.secret.encode()),
            passphrases=[""] + [p for p in extra.get("passphrases") or [] if p],
        )
    if kind == "electrum_v2":
        hits, wallets, notes = addresses_from_electrum(
            candidate.secret,
            extra.get("electrum_type") or "standard",
            count=address_count,
        )
        return _make(
            "electrum_v2",
            candidate.secret,
            candidate.secret,
            [source],
            hits,
            wallets,
            notes,
            fingerprint(b"electrum-v2", candidate.secret.encode()),
        )
    if kind == "xkey":
        ident = xkey_identity(candidate.secret)
        if ident is None:
            return None
        derived = addresses_from_xkey(candidate.secret, count=address_count, deep=deep)
        if derived is None:
            return None
        hits, wallets, notes, meta = derived
        return _make(
            "xprv" if meta["private"] else "xpub",
            candidate.secret,
            candidate.secret,
            [source],
            hits,
            wallets,
            notes,
            ident,
        )
    if kind == "keystore":
        address = extra.get("address") or ""
        hits = []
        if address:
            hits.append(AddressHit("ethereum", "mainnet", "eip55", "keystore", checksum_eth(address)))
        return _make(
            "keystore",
            "",
            "",
            [source],
            hits,
            [WALLET_HINTS["keystore"]],
            [
                "Encrypted Ethereum keystore (UTC/JSON). The password was not tested and the private key was not decrypted.",
                f"Cipher {extra.get('cipher') or 'unknown'}, KDF {extra.get('kdf') or 'unknown'}."
                if extra.get("cipher") or extra.get("kdf")
                else "Keystore structure recognized.",
            ],
            fingerprint(b"keystore", candidate.secret.encode()),
        )
    if kind == "watch_address":
        chain = extra.get("chain") or "bitcoin"
        network = extra.get("network") or "mainnet"
        fmt = extra.get("format") or "address"
        verification = extra.get("verification") or "checksum_ok"
        hits = [AddressHit(chain, network, fmt, "watched", candidate.secret if chain == "bitcoin" else checksum_eth(candidate.secret))]
        finding = _make(
            "watch_address",
            "",
            "",
            [source],
            hits,
            ["Address only — no signing key in this file."],
            ["Checksum-valid address. Useful as a watch-only clue when the backup has no secret."],
            fingerprint(b"addr", chain.encode(), candidate.secret.lower().encode()),
        )
        finding.verification = verification if chain == "ethereum" else "checksum_ok"
        finding.redacted = "address only — no secret"
        return finding
    return None


def _make(
    kind: str,
    canonical_secret: str,
    display_secret: str,
    sources: list[SourceRef],
    hits: list[AddressHit],
    wallets: list[str],
    notes: list[str],
    ident: str,
    passphrases: list[str] | None = None,
) -> Finding:
    chains = sorted({hit.chain for hit in hits})
    return Finding(
        id=ident,
        kind=kind,
        verification="valid",
        chains=chains,
        fingerprint=ident,
        secret=display_secret,
        redacted=redact(kind, display_secret),
        passphrases=passphrases or [],
        sources=sources,
        addresses=_unique_hits(hits),
        notes=[note for note in notes if note],
        wallets=list(dict.fromkeys(wallets)),
    )


def _unique_hits(hits: list[AddressHit]) -> list[AddressHit]:
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[AddressHit] = []
    for hit in hits:
        key = (hit.chain, hit.path, hit.address, hit.passphrase)
        if key in seen:
            continue
        seen.add(key)
        unique.append(hit)
    return unique


def _merge(existing: Finding, new: Finding) -> None:
    known = {(s.file, s.line) for s in existing.sources}
    for source in new.sources:
        if (source.file, source.line) not in known:
            existing.sources.append(source)
            known.add((source.file, source.line))
    if new.kind == "xprv" and existing.kind == "xpub":
        existing.kind = "xprv"
        existing.secret = new.secret
        existing.redacted = new.redacted
    if len(new.secret) > len(existing.secret):
        existing.secret = new.secret
        existing.redacted = new.redacted
    have = {(a.chain, a.path, a.address, a.passphrase) for a in existing.addresses}
    for address in new.addresses:
        key = (address.chain, address.path, address.address, address.passphrase)
        if key not in have:
            existing.addresses.append(address)
            have.add(key)
    for note in new.notes:
        if note not in existing.notes:
            existing.notes.append(note)


def _drop_watched_duplicates(findings: list[Finding]) -> None:
    owned = {
        hit.address
        for finding in findings
        if finding.kind != "watch_address"
        for hit in finding.addresses
    }
    findings[:] = [
        finding
        for finding in findings
        if finding.kind != "watch_address" or not any(hit.address in owned for hit in finding.addresses)
    ]


def _attach_balances(findings: list[Finding], *, limit: int, warnings: list[str]) -> None:
    items: list[tuple[str, str, str]] = []
    for finding in findings:
        for hit in finding.addresses:
            items.append((hit.chain, hit.network, hit.address))
    try:
        looked = lookup_many(items, limit=limit)
    except Exception as exc:
        warnings.append(f"Balance lookup failed: {exc}")
        return
    capped = any(item.get("status") == "capped" for item in looked.values())
    if capped:
        warnings.append(f"Balance checks were capped at {limit} unique addresses.")
    for finding in findings:
        for hit in finding.addresses:
            hit.balance = looked.get((hit.chain, hit.network, hit.address))


def _sort_key(finding: Finding) -> tuple:
    funded = 0
    for hit in finding.addresses:
        balance = hit.balance or {}
        try:
            if int(balance.get("balance_raw") or 0) > 0 or int(balance.get("tx_count") or 0) > 0:
                funded += 1
        except (TypeError, ValueError):
            continue
    return (-funded, finding.kind, finding.sources[0].file if finding.sources else "")


def _guess_line(name: str, secret: str) -> int:
    return 1 if secret else 1
