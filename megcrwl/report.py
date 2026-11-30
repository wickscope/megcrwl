"""Local report rendering. Text output hides secrets unless explicitly requested."""

from __future__ import annotations

import json
import os
from typing import Any

from megcrwl.models import Report


def dump_json(report: Report, *, include_secrets: bool) -> str:
    return json.dumps(report.to_dict(include_secrets=include_secrets), indent=2)


def write_json(report: Report, path: str, *, include_secrets: bool) -> None:
    payload = dump_json(report, include_secrets=include_secrets).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    descriptor = os.open(path, flags, 0o600)
    try:
        os.write(descriptor, payload)
    finally:
        os.close(descriptor)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def render_text(report: Report, *, show_secrets: bool) -> str:
    from megcrwl.banner import BANNER

    stats = report.stats
    lines = [
        BANNER.strip(),
        "",
        report.to_dict(include_secrets=False)["secrets_policy"],
        f"root: {report.root}",
        (
            f"files scanned: {stats.files_scanned}  skipped: {stats.files_skipped}  "
            f"bytes: {stats.bytes_scanned}"
        ),
        f"findings: {stats.findings}  duplicates collapsed: {stats.duplicates_collapsed}  balances: {report.balances}",
        "",
    ]
    if report.warnings:
        lines.append("warnings:")
        lines.extend(f"  - {warning}" for warning in report.warnings)
        lines.append("")
    if not report.findings:
        lines.append("No supported secrets or addresses found.")
        return "\n".join(lines) + "\n"
    for index, finding in enumerate(report.findings, start=1):
        chains = ", ".join(finding.chains) or "unknown"
        lines.append(f"[{index}] {finding.kind}  {finding.verification}  {chains}")
        for source in finding.sources:
            lines.append(f"    source: {source.file}:{source.line}")
        if show_secrets and finding.secret:
            lines.append(f"    secret: {finding.secret}")
            for passphrase in finding.passphrases:
                if passphrase:
                    lines.append(f"    passphrase: {passphrase}")
        else:
            lines.append(f"    secret: {finding.redacted}")
            if any(finding.passphrases):
                lines.append(
                    f"    passphrases labeled nearby: {sum(1 for p in finding.passphrases if p)}"
                )
        if finding.wallets:
            lines.append("    wallets: " + "; ".join(finding.wallets))
        for note in finding.notes:
            lines.append(f"    note: {note}")
        for hit in finding.addresses:
            balance = _format_balance(hit.balance)
            passphrase = ""
            if hit.passphrase:
                passphrase = "  passphrase" if not show_secrets else "  passphrase-set"
            lines.append(
                f"    {hit.chain:9} {hit.format:14} {hit.path:24} {hit.address}{passphrase}{balance}"
            )
        lines.append("")
    return "\n".join(lines)


def _format_balance(balance: dict[str, Any] | None) -> str:
    if not balance:
        return ""
    status = balance.get("status")
    if status == "error":
        return f"  balance unavailable ({balance.get('error')})"
    if status == "capped":
        return "  balance not checked (cap)"
    if status not in {None, "ok"}:
        return ""
    text = f"  {balance.get('balance')} {balance.get('unit')}  txs {balance.get('tx_count')}"
    tokens = balance.get("tokens") or []
    if tokens:
        shown = ", ".join(f"{token.get('amount')} {token.get('symbol')}" for token in tokens[:4])
        text += f"  tokens {shown}"
    return text
