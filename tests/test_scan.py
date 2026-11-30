"""End-to-end scan and redaction."""

from __future__ import annotations

import json
import stat

from megcrwl.report import render_text, write_json
from megcrwl.scan import scan_files, scan_path

WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
ABANDON = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)


def test_scan_dedup_and_binary_strings(tmp_path):
    folder = tmp_path / "backups"
    folder.mkdir()
    (folder / "notes.txt").write_text(f"seed phrase:\n{ABANDON}\n\nwif {WIF}\n", encoding="utf-8")
    (folder / "copy.log").write_text(f"another copy {WIF}\n", encoding="utf-8")
    blob = b"\x00\x01binary" + WIF.encode() + b"\x00trailing"
    (folder / "wallet.dat").write_bytes(blob)
    report = scan_path(folder, balances=False, address_count=1)
    kinds = {finding.kind for finding in report.findings}
    assert "bip39" in kinds
    assert "wif" in kinds
    wif = next(finding for finding in report.findings if finding.kind == "wif")
    assert len(wif.sources) >= 2
    assert any(source.file.endswith("wallet.dat") for source in wif.sources)
    text = render_text(report, show_secrets=False)
    assert WIF not in text
    assert "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S" in text


def test_json_report_permissions(tmp_path):
    report = scan_files([("a.txt", WIF + "\n")], root="memory", balances=False, address_count=1)
    target = tmp_path / "report.json"
    write_json(report, str(target), include_secrets=False)
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["findings"][0]["secret"] is None


def test_keystore_not_decrypted():
    keystore = {
        "version": 3,
        "address": "2c7536e3605d9c16a7a3d7b1898e529396a65c23",
        "crypto": {
            "ciphertext": "aa" * 32,
            "cipherparams": {"iv": "bb" * 16},
            "cipher": "aes-128-ctr",
            "kdf": "scrypt",
            "mac": "cc" * 32,
        },
    }
    report = scan_files([("utc.json", json.dumps(keystore))], balances=False)
    finding = next(item for item in report.findings if item.kind == "keystore")
    assert finding.secret == ""
    assert any("not decrypted" in note for note in finding.notes)
