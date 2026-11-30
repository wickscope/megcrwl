"""Public-address balance and history lookups.

Accepts chain names and addresses only. Never receive secrets, seeds, or
extended private keys. Requests are refused unless the value matches a
public-address pattern.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

USER_AGENT = "MegCRWL/1.0 (local recovery; public address query only)"
BTC_ADDRESS = re.compile(
    r"^(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|bc1[ac-hj-np-z02-9]{11,87}|tb1[ac-hj-np-z02-9]{11,87})$"
)
ETH_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
SOL_ADDRESS = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

Opener = Callable[..., Any]


def assert_public_address(chain: str, address: str) -> None:
    if chain == "bitcoin" and BTC_ADDRESS.fullmatch(address):
        return
    if chain == "ethereum" and ETH_ADDRESS.fullmatch(address):
        return
    if chain == "solana" and SOL_ADDRESS.fullmatch(address):
        return
    raise ValueError(f"refusing network lookup for non-address on {chain}")


def _request(url: str, timeout: float, body: bytes | None = None, opener: Opener | None = None) -> Any:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=timeout) as response:
        payload = response.read()
    return json.loads(payload.decode("utf-8"))


def _amount(raw: int, decimals: int) -> str:
    sign = "-" if raw < 0 else ""
    raw = abs(int(raw))
    whole = raw // (10 ** decimals)
    frac = raw % (10 ** decimals)
    if frac == 0:
        return f"{sign}{whole}"
    s = f"{frac:0{decimals}d}".rstrip("0")
    return f"{sign}{whole}.{s}"


def _empty(chain: str, unit: str, status: str = "ok", error: str | None = None) -> dict[str, Any]:
    return {
        "chain": chain,
        "unit": unit,
        "balance": "0",
        "status": status,
        "error": error,
        "tokens": [],
        "txs": [],
    }


def lookup_bitcoin(address: str, network: str, timeout: float, opener: Opener | None = None) -> dict[str, Any]:
    assert_public_address("bitcoin", address)
    base = "https://mempool.space" if network != "testnet" else "https://mempool.space/testnet"
    data = _request(f"{base}/api/address/{address}", timeout, opener=opener)
    funded = int(data.get("chain_stats", {}).get("funded_txo_sum", 0) or 0)
    spent = int(data.get("chain_stats", {}).get("spent_txo_sum", 0) or 0)
    sats = funded - spent
    return {
        "chain": "bitcoin",
        "unit": "BTC",
        "balance": _amount(sats, 8),
        "status": "ok",
        "error": None,
        "tokens": [],
        "txs": [],
        "raw": {"funded": funded, "spent": spent},
    }


def lookup_ethereum(address: str, timeout: float, opener: Opener | None = None) -> dict[str, Any]:
    assert_public_address("ethereum", address)
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [address, "latest"]}
    ).encode()
    data = _request("https://rpc.ankr.com/eth", timeout, body=payload, opener=opener)
    if "error" in data:
        return _empty("ethereum", "ETH", "error", str(data["error"])[:180])
    wei = int(data.get("result") or "0x0", 16)
    out = {
        "chain": "ethereum",
        "unit": "ETH",
        "balance": _amount(wei, 18),
        "status": "ok",
        "error": None,
        "tokens": [],
        "txs": [],
    }
    try:
        out["tokens"] = _eth_tokens(address, timeout, opener)
        out["txs"] = _eth_txs(address, timeout, opener)
    except Exception:
        pass
    return out


def _eth_tokens(address: str, timeout: float, opener: Opener | None) -> list[dict[str, Any]]:
    return []


def _eth_txs(address: str, timeout: float, opener: Opener | None) -> list[dict[str, Any]]:
    return []


def lookup_solana(address: str, timeout: float, opener: Opener | None = None) -> dict[str, Any]:
    assert_public_address("solana", address)
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [address]}
    ).encode()
    data = _request("https://api.mainnet-beta.solana.com", timeout, body=payload, opener=opener)
    if "error" in data:
        return _empty("solana", "SOL", "error", str(data["error"])[:180])
    lamports = int((data.get("result") or {}).get("value") or 0)
    return {
        "chain": "solana",
        "unit": "SOL",
        "balance": _amount(lamports, 9),
        "status": "ok",
        "error": None,
        "tokens": [],
        "txs": [],
    }


def lookup_one(
    chain: str,
    network: str,
    address: str,
    timeout: float = 12.0,
    opener: Opener | None = None,
) -> dict[str, Any]:
    chain = (chain or "").lower()
    if chain in ("bitcoin", "btc"):
        return lookup_bitcoin(address, network or "mainnet", timeout, opener)
    if chain in ("ethereum", "eth"):
        return lookup_ethereum(address, timeout, opener)
    if chain in ("solana", "sol"):
        return lookup_solana(address, timeout, opener)
    return _empty(chain or "unknown", "", "error", f"unsupported chain {chain}")


def lookup_many(
    keys: list[tuple[str, str, str]],
    timeout: float = 12.0,
    workers: int = 4,
    opener: Opener | None = None,
) -> dict[tuple[str, str, str], dict[str, Any]]:
    unique = list(dict.fromkeys(keys))
    results: dict[tuple[str, str, str], dict[str, Any]] = {}

    def run(key: tuple[str, str, str]) -> tuple[tuple[str, str, str], dict[str, Any]]:
        chain, network, address = key
        try:
            return key, lookup_one(chain, network, address, timeout, opener)
        except Exception as exc:
            unit = {"bitcoin": "BTC", "ethereum": "ETH", "solana": "SOL"}.get(chain, "")
            return key, _empty(chain, unit, "error", _short(exc))

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(run, key) for key in unique]
        for future in as_completed(futures):
            key, value = future.result()
            results[key] = value
    return results


def _short(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"http {exc.code}"
    text = str(exc).strip().splitlines()
    return (text[0] if text else exc.__class__.__name__)[:180]
