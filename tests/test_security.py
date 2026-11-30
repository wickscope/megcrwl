"""Network lookups must refuse secrets."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from megcrwl.balance import assert_public_address, lookup_bitcoin, lookup_many

ROOT = Path(__file__).resolve().parents[1]
WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
FORBIDDEN = (
    "eth_sendTransaction",
    "eth_sendRawTransaction",
    "sendrawtransaction",
    "sendtoaddress",
    "signTransaction",
)


def test_source_never_signs_or_sends():
    offenders = []
    for path in (ROOT / "megcrwl").glob("*.py"):
        text = path.read_text(encoding="utf-8")
        for token in FORBIDDEN:
            if token in text:
                offenders.append(f"{path.name}: {token}")
    assert offenders == []


def test_balance_module_has_no_secret_vocabulary():
    text = (ROOT / "megcrwl" / "balance.py").read_text(encoding="utf-8").lower()
    for token in ("mnemonic", "xprv", "wif", "private_key", "passphrase", "seed_hex"):
        assert token not in text


def test_lookup_refuses_secrets_and_only_sends_the_address():
    with pytest.raises(ValueError):
        assert_public_address("bitcoin", WIF)
    with pytest.raises(ValueError):
        lookup_many([("bitcoin", "mainnet", WIF)])

    calls: list[tuple[str, bytes | None]] = []

    class _Response:
        def __init__(self, payload: bytes):
            self._payload = payload

        def read(self) -> bytes:
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def opener(request, timeout=None):
        calls.append((request.full_url, request.data))
        if request.full_url.endswith("/txs"):
            body = b"[]"
        else:
            body = json.dumps(
                {
                    "chain_stats": {
                        "funded_txo_sum": 1500,
                        "spent_txo_sum": 500,
                        "tx_count": 2,
                    },
                    "mempool_stats": {},
                }
            ).encode()
        return _Response(body)

    address = "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S"
    result = lookup_bitcoin(address, "mainnet", timeout=2, opener=opener)
    assert result["balance"] == "0.00001"
    blob = " ".join(url + (data.decode() if data else "") for url, data in calls)
    assert address in blob
    assert WIF not in blob
