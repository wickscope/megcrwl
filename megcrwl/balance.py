"""Public-address balance and history lookups.

Accepts chain names and addresses only. Never receive secrets, seeds, or
extended private keys. Requests are rate-limited and fail soft.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from megcrwl.models import AddressHit


@dataclass
class BalanceResult:
    chain: str
    address: str
    balance: Optional[float] = None
    unit: str = ""
    raw: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


_UA = "MegCRWL/1.0 (local recovery scanner; public addresses only)"
_TIMEOUT = 12
_LAST: Dict[str, float] = {}
_MIN_INTERVAL = 0.35


def _throttle(key: str) -> None:
    now = time.monotonic()
    last = _LAST.get(key, 0.0)
    wait = _MIN_INTERVAL - (now - last)
    if wait > 0:
        time.sleep(wait)
    _LAST[key] = time.monotonic()


def _get_json(url: str, headers: Optional[Dict[str, str]] = None) -> Tuple[Optional[Dict], Optional[str]]:
    h = {"User-Agent": _UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:
        return None, str(e)[:120]


def _btc_mempool(address: str) -> BalanceResult:
    _throttle("mempool")
    url = f"https://mempool.space/api/address/{address}"
    data, err = _get_json(url)
    if err:
        return BalanceResult("btc", address, error=err)
    try:
        funded = data.get("chain_stats", {}).get("funded_txo_sum", 0) or 0
        spent = data.get("chain_stats", {}).get("spent_txo_sum", 0) or 0
        sats = int(funded) - int(spent)
        return BalanceResult("btc", address, balance=sats / 1e8, unit="BTC", raw=data)
    except Exception as e:
        return BalanceResult("btc", address, error=str(e)[:120])


def _eth_ankr_or_etherscan(address: str) -> BalanceResult:
    # Prefer public Ankr then fall back style; no API key required for basic
    _throttle("eth")
    # eth_getBalance via public RPC
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getBalance",
        "params": [address, "latest"],
    }
    url = "https://rpc.ankr.com/eth"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"User-Agent": _UA, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            body = json.loads(resp.read().decode())
            hexbal = body.get("result")
            if hexbal is None:
                return BalanceResult("eth", address, error=str(body.get("error", "no result"))[:120])
            wei = int(hexbal, 16)
            return BalanceResult("eth", address, balance=wei / 1e18, unit="ETH", raw=body)
    except Exception as e:
        return BalanceResult("eth", address, error=str(e)[:120])


def _sol_rpc(address: str) -> BalanceResult:
    _throttle("sol")
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getBalance",
        "params": [address],
    }
    url = "https://api.mainnet-beta.solana.com"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"User-Agent": _UA, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            body = json.loads(resp.read().decode())
            if "error" in body:
                return BalanceResult("sol", address, error=str(body["error"])[:120])
            lamports = body.get("result", {}).get("value")
            if lamports is None:
                return BalanceResult("sol", address, error="no value")
            return BalanceResult("sol", address, balance=lamports / 1e9, unit="SOL", raw=body)
    except Exception as e:
        return BalanceResult("sol", address, error=str(e)[:120])


def lookup(chain: str, address: str) -> BalanceResult:
    c = (chain or "").lower().strip()
    if c in ("btc", "bitcoin"):
        return _btc_mempool(address)
    if c in ("eth", "ethereum"):
        return _eth_ankr_or_etherscan(address)
    if c in ("sol", "solana"):
        return _sol_rpc(address)
    return BalanceResult(c or "unknown", address, error=f"unsupported chain {chain}")


def enrich_hits(hits: List[AddressHit], offline: bool = False) -> List[AddressHit]:
    if offline:
        return hits
    out: List[AddressHit] = []
    for h in hits:
        if not h.address:
            out.append(h)
            continue
        res = lookup(h.chain, h.address)
        if res.error:
            h.balance_error = res.error
        else:
            h.balance = res.balance
            h.balance_unit = res.unit
        out.append(h)
    return out
