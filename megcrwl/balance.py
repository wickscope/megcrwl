"""Public-address balance and history lookups.

This module accepts chain names and addresses only. It must never receive
secrets, seeds, or extended private keys. Requests are refused unless the
value matches a public-address pattern.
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
    scale = 10**decimals
    whole, frac = divmod(raw, scale)
    if frac == 0:
        return f"{sign}{whole}"
    text = f"{frac:0{decimals}d}".rstrip("0")
    return f"{sign}{whole}.{text}"


def _empty(chain: str, unit: str, status: str = "ok", error: str | None = None) -> dict[str, Any]:
    return {
        "status": status,
        "chain": chain,
        "unit": unit,
        "balance_raw": "0",
        "balance": "0",
        "tx_count": 0,
        "recent_txs": [],
        "tokens": [],
        "error": error,
    }


def lookup_bitcoin(address: str, network: str, timeout: float, opener: Opener | None = None) -> dict[str, Any]:
    assert_public_address("bitcoin", address)
    host = "https://mempool.space/testnet/api" if network == "testnet" else "https://mempool.space/api"
    try:
        info = _request(f"{host}/address/{address}", timeout, opener=opener)
        chain = info.get("chain_stats") or {}
        mempool = info.get("mempool_stats") or {}
        funded = int(chain.get("funded_txo_sum") or 0) + int(mempool.get("funded_txo_sum") or 0)
        spent = int(chain.get("spent_txo_sum") or 0) + int(mempool.get("spent_txo_sum") or 0)
        sats = funded - spent
        tx_count = int(chain.get("tx_count") or 0) + int(mempool.get("tx_count") or 0)
        recent: list[dict[str, Any]] = []
        if tx_count:
            txs = _request(f"{host}/address/{address}/txs", timeout, opener=opener)
            if isinstance(txs, list):
                for tx in txs[:5]:
                    status = tx.get("status") or {}
                    recent.append(
                        {
                            "id": tx.get("txid"),
                            "confirmed": bool(status.get("confirmed")),
                            "block": status.get("block_height"),
                        }
                    )
        result = _empty("bitcoin", "BTC")
        result.update(
            {
                "balance_raw": str(sats),
                "balance": _amount(sats, 8),
                "tx_count": tx_count,
                "recent_txs": recent,
            }
        )
        return result
    except Exception as exc:
        return _empty("bitcoin", "BTC", "error", _short(exc))


def lookup_ethereum(address: str, timeout: float, opener: Opener | None = None) -> dict[str, Any]:
    assert_public_address("ethereum", address)
    endpoints = ("https://ethereum.publicnode.com", "https://cloudflare-eth.com")
    last_error = "ethereum rpc unavailable"
    for endpoint in endpoints:
        try:
            batch = [
                {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [address, "latest"]},
                {"jsonrpc": "2.0", "id": 2, "method": "eth_getTransactionCount", "params": [address, "latest"]},
            ]
            payload = _request(endpoint, timeout, json.dumps(batch).encode(), opener)
            by_id = {item.get("id"): item for item in payload} if isinstance(payload, list) else {}
            wei = int((by_id.get(1) or {}).get("result") or "0x0", 16)
            nonce = int((by_id.get(2) or {}).get("result") or "0x0", 16)
            result = _empty("ethereum", "ETH")
            result["tokens"] = _eth_tokens(address, timeout, opener)
            if wei or nonce or result["tokens"]:
                result["recent_txs"] = _eth_txs(address, timeout, opener)
            tx_count = nonce
            if result["recent_txs"]:
                tx_count = max(tx_count, len(result["recent_txs"]))
            result.update({"balance_raw": str(wei), "balance": _amount(wei, 18), "tx_count": tx_count})
            return result
        except Exception as exc:
            last_error = _short(exc)
    return _empty("ethereum", "ETH", "error", last_error)


def _eth_tokens(address: str, timeout: float, opener: Opener | None) -> list[dict[str, Any]]:
    assert_public_address("ethereum", address)
    url = f"https://eth.blockscout.com/api/v2/addresses/{address}/token-balances"
    try:
        payload = _request(url, timeout, opener=opener)
    except Exception:
        return []
    if not isinstance(payload, list):
        return []
    tokens = []
    for item in payload[:12]:
        if not isinstance(item, dict):
            continue
        token = item.get("token") or {}
        raw_value = item.get("value") or "0"
        try:
            amount = int(raw_value)
        except (TypeError, ValueError):
            continue
        if amount <= 0:
            continue
        decimals = int(token.get("decimals") or 0)
        tokens.append(
            {
                "symbol": token.get("symbol") or "TOKEN",
                "amount": _amount(amount, decimals),
                "amount_raw": str(amount),
                "contract": token.get("address_hash") or token.get("address") or "",
            }
        )
    return tokens


def _eth_txs(address: str, timeout: float, opener: Opener | None) -> list[dict[str, Any]]:
    assert_public_address("ethereum", address)
    url = f"https://eth.blockscout.com/api/v2/addresses/{address}/transactions"
    try:
        payload = _request(url, timeout, opener=opener)
    except Exception:
        return []
    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return []
    recent = []
    for tx in items[:5]:
        if not isinstance(tx, dict):
            continue
        recent.append(
            {
                "id": tx.get("hash"),
                "confirmed": tx.get("status") in {"ok", "success", 1, "1"},
                "block": tx.get("block_number") or tx.get("block"),
            }
        )
    return recent


def lookup_solana(address: str, timeout: float, opener: Opener | None = None) -> dict[str, Any]:
    assert_public_address("solana", address)
    endpoint = "https://api.mainnet-beta.solana.com"
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [address]},
        {"jsonrpc": "2.0", "id": 2, "method": "getSignaturesForAddress", "params": [address, {"limit": 5}]},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "getTokenAccountsByOwner",
            "params": [
                address,
                {"programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"},
                {"encoding": "jsonParsed"},
            ],
        },
    ]
    try:
        payload = _request(endpoint, timeout, json.dumps(batch).encode(), opener)
    except Exception as exc:
        return _empty("solana", "SOL", "error", _short(exc))
    by_id = {item.get("id"): item for item in payload} if isinstance(payload, list) else {}
    try:
        lamports = int(((by_id.get(1) or {}).get("result") or {}).get("value") or 0)
    except (TypeError, ValueError):
        lamports = 0
    sigs = ((by_id.get(2) or {}).get("result") or []) if isinstance(by_id.get(2), dict) else []
    recent = []
    if isinstance(sigs, list):
        for sig in sigs[:5]:
            if isinstance(sig, dict):
                recent.append(
                    {
                        "id": sig.get("signature"),
                        "confirmed": sig.get("confirmationStatus") in {"confirmed", "finalized"},
                        "block": sig.get("slot"),
                    }
                )
    tokens = []
    token_result = ((by_id.get(3) or {}).get("result") or {}).get("value") if isinstance(by_id.get(3), dict) else []
    if isinstance(token_result, list):
        for entry in token_result[:12]:
            try:
                info = entry["account"]["data"]["parsed"]["info"]
                amount = info["tokenAmount"]
                if int(amount.get("amount") or 0) <= 0:
                    continue
                tokens.append(
                    {
                        "symbol": (info.get("mint") or "")[:8],
                        "amount": str(amount.get("uiAmountString") or amount.get("uiAmount") or "0"),
                        "amount_raw": str(amount.get("amount")),
                        "contract": info.get("mint") or "",
                    }
                )
            except (KeyError, TypeError, ValueError):
                continue
    result = _empty("solana", "SOL")
    result.update(
        {
            "balance_raw": str(lamports),
            "balance": _amount(lamports, 9),
            "tx_count": len(sigs) if isinstance(sigs, list) else 0,
            "recent_txs": recent,
            "tokens": tokens,
        }
    )
    if isinstance(sigs, list) and len(sigs) >= 5:
        result["tx_count_note"] = "at least 5 recent signatures"
    return result


def lookup_one(chain: str, network: str, address: str, timeout: float = 8.0, opener: Opener | None = None) -> dict[str, Any]:
    if chain == "bitcoin":
        return lookup_bitcoin(address, network, timeout, opener)
    if chain == "ethereum":
        return lookup_ethereum(address, timeout, opener)
    if chain == "solana":
        return lookup_solana(address, timeout, opener)
    raise ValueError(f"unsupported chain {chain}")


def lookup_many(
    items: list[tuple[str, str, str]],
    *,
    timeout: float = 8.0,
    workers: int = 6,
    limit: int = 48,
    opener: Opener | None = None,
) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Look up unique (chain, network, address) tuples. `opener` is for tests."""
    unique: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for chain, network, address in items:
        key = (chain, network, address)
        if key in seen:
            continue
        seen.add(key)
        assert_public_address(chain, address)
        unique.append(key)
    capped = unique[limit:]
    unique = unique[:limit]
    results: dict[tuple[str, str, str], dict[str, Any]] = {}
    for key in capped:
        chain, _network, _address = key
        unit = {"bitcoin": "BTC", "ethereum": "ETH", "solana": "SOL"}.get(chain, "")
        results[key] = _empty(chain, unit, "capped", "address check cap reached")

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
