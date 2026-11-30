"""CLI stdin contract used by the local dashboard."""

from __future__ import annotations

import base64
import io
import json

from megcrwl.cli import main

WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"


def test_stdin_base64_binary_is_redacted(monkeypatch, capsys):
    raw = b"\x00\xffwallet-dat" + WIF.encode() + b"\x00"
    payload = json.dumps(
        {
            "files": [
                {
                    "name": "wallet.dat",
                    "encoding": "base64",
                    "content": base64.b64encode(raw).decode(),
                }
            ],
            "balances": False,
            "address_count": 1,
        }
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    assert main(["scan", "--stdin", "--format", "json", "--offline", "--redact"]) == 0
    stdout = capsys.readouterr().out
    assert WIF not in stdout
    report = json.loads(stdout)
    assert report["findings"][0]["kind"] == "wif"
    assert any(
        hit["address"] == "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S"
        for hit in report["findings"][0]["addresses"]
    )
