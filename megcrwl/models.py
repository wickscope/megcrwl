"""Plain data objects for scan results. Secrets never leave these objects except into a local report."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class SourceRef:
    file: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {"file": self.file, "line": self.line}


@dataclass
class AddressHit:
    chain: str
    network: str
    format: str
    path: str
    address: str
    passphrase: str = ""
    balance: dict[str, Any] | None = None

    def to_dict(self, *, include_secrets: bool) -> dict[str, Any]:
        data = asdict(self)
        if not include_secrets:
            data["passphrase"] = "set" if self.passphrase else ""
        return data


@dataclass
class Finding:
    id: str
    kind: str
    verification: str
    chains: list[str]
    fingerprint: str
    secret: str
    redacted: str
    passphrases: list[str] = field(default_factory=list)
    sources: list[SourceRef] = field(default_factory=list)
    addresses: list[AddressHit] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    wallets: list[str] = field(default_factory=list)

    def to_dict(self, *, include_secrets: bool) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "verification": self.verification,
            "chains": list(self.chains),
            "fingerprint": self.fingerprint,
            "secret": self.secret if include_secrets else None,
            "redacted": self.redacted,
            "passphrases": list(self.passphrases) if include_secrets else [
                "set" if p else "" for p in self.passphrases
            ],
            "sources": [s.to_dict() for s in self.sources],
            "addresses": [a.to_dict(include_secrets=include_secrets) for a in self.addresses],
            "notes": list(self.notes),
            "wallets": list(self.wallets),
        }


@dataclass
class ScanStats:
    files_seen: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    candidates: int = 0
    findings: int = 0
    duplicates_collapsed: int = 0

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


@dataclass
class Report:
    root: str
    stats: ScanStats
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)
    balances: str = "off"
    version: str = "1.0.0"
    scanned_at: str = ""

    def to_dict(self, *, include_secrets: bool) -> dict[str, Any]:
        return {
            "tool": "megcrwl",
            "version": self.version,
            "secrets_policy": (
                "Private material stays in this local report. "
                "Network calls, when enabled, receive only derived public addresses. "
                "MegCRWL does not sign or broadcast transactions."
            ),
            "root": self.root,
            "balances": self.balances,
            "scanned_at": self.scanned_at,
            "stats": self.stats.to_dict(),
            "warnings": list(self.warnings),
            "findings": [f.to_dict(include_secrets=include_secrets) for f in self.findings],
        }
