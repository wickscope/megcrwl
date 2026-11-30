"""Pull candidate secrets out of text. Validation happens before anything is kept."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from megcrwl.derive import (
    bip39_valid,
    decode_mini,
    decode_sol_keypair,
    decode_sol_seed,
    decode_wif,
    electrum_v2_type,
    eth_address_valid,
    valid_scalar,
    xkey_identity,
)
from megcrwl.words import LENGTHS, WORDSET

B58_ALPHABET = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
B58_TOKEN = re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{22,120}(?![1-9A-HJ-NP-Za-km-z])")
XKEY_START = re.compile(r"(?:xprv|xpub|yprv|ypub|zprv|zpub|tprv|tpub|uprv|upub|vprv|vpub)")
WIF_START = re.compile(r"[5KL9c]")
MINI_START = re.compile(r"S")
HEX_TOKEN = re.compile(r"(?<![0-9a-fA-F])(0x)?([0-9a-fA-F]{64})(?![0-9a-fA-F])")
ETH_ADDR = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
BTC_ADDR = re.compile(
    r"(?<![1-9A-HJ-NP-Za-km-z])(?:[13][1-9A-HJ-NP-Za-km-z]{25,33}|bc1[ac-hj-np-z02-9]{11,87}|tb1[ac-hj-np-z02-9]{11,87})(?![1-9A-HJ-NP-Za-km-z])"
)
WORD = re.compile(r"[A-Za-z]+")
PASS_RE = re.compile(
    r"(?i)\b(?:passphrase|bip39[ _-]?passphrase|25th[ _-]?word)\b\s*[:=]\s*[\"']?([^\s\"']{1,80})"
)
POS_KEY = re.compile(
    r"(?i)private[ _-]?key|privkey|priv[ _-]?key|secret[ _-]?key|ethereum|eth[ _-]?key|wallet|seed|mnemonic"
)
NEG_KEY = re.compile(
    r"(?i)\b(txid|txhash|tx_hash|transaction|sha256|keccak|signature|merkle|blockhash|commitment|scriptpubkey|pubkey|public)\b"
)
SOL_POS = re.compile(r"(?i)solana|phantom|solflare|secret[ _-]?key|private[ _-]?key|seed")
SOL_ARRAY = re.compile(r"\[(?:\s*\d{1,3}\s*,){63}\s*\d{1,3}\s*\]", re.S)
SOL_SEED_ARRAY = re.compile(r"\[(?:\s*\d{1,3}\s*,){31}\s*\d{1,3}\s*\]", re.S)

XKEY_PREFIXES = (
    "xprv", "xpub", "yprv", "ypub", "zprv", "zpub",
    "tprv", "tpub", "uprv", "upub", "vprv", "vpub",
)


@dataclass
class Candidate:
    kind: str
    secret: str
    line: int
    extra: dict[str, Any] = field(default_factory=dict)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _window(text: str, start: int, end: int, before: int = 80, after: int = 40) -> str:
    return text[max(0, start - before) : min(len(text), end + after)]


def _passphrases(text: str, start: int, end: int) -> list[str]:
    window = text[max(0, start - 280) : min(len(text), end + 420)]
    found: list[str] = []
    for match in PASS_RE.finditer(window):
        value = match.group(1).strip().strip(",;")
        if value and value.lower() not in {"empty", "none", "null", "false"} and value not in found:
            found.append(value)
    return found[:2]


def _ints(blob: str) -> list[int] | None:
    try:
        values = json.loads(blob)
    except json.JSONDecodeError:
        return None
    if not isinstance(values, list) or not all(isinstance(n, int) and 0 <= n <= 255 for n in values):
        return None
    return values


def _consider_hex(token_hex: str, has_0x: bool, text: str, start: int, end: int, line_count: int) -> bool:
    window = _window(text, start, end)
    positive = POS_KEY.search(window) is not None
    negative = NEG_KEY.search(window) is not None
    if negative and not positive:
        return False
    if positive:
        return True
    stripped = text.strip()
    if len(stripped) <= 80 and line_count <= 3:
        return True
    return False


def _b58_run(text: str, start: int, limit: int) -> str:
    chars: list[str] = []
    for char in text[start : start + limit]:
        if char not in B58_ALPHABET:
            break
        chars.append(char)
    return "".join(chars)


def extract_candidates(text: str) -> list[Candidate]:
    found: list[Candidate] = []
    seen: set[tuple[str, str]] = set()
    line_count = text.count("\n") + 1

    def add(kind: str, secret: str, index: int, extra: dict[str, Any] | None = None) -> None:
        key = (kind, secret)
        if key in seen:
            return
        seen.add(key)
        found.append(Candidate(kind=kind, secret=secret, line=line_of(text, index), extra=extra or {}))

    for match in XKEY_START.finditer(text):
        run = _b58_run(text, match.start(), 120)
        for size in range(min(len(run), 112), 99, -1):
            token = run[:size]
            if xkey_identity(token):
                add("xkey", token, match.start())
                break

    for match in WIF_START.finditer(text):
        run = _b58_run(text, match.start(), 52)
        for size in (52, 51):
            if len(run) < size:
                continue
            token = run[:size]
            wif = decode_wif(token)
            if wif is None:
                continue
            raw, compressed, network = wif
            add(
                "wif",
                token,
                match.start(),
                {"priv_hex": raw.hex(), "compressed": compressed, "network": network},
            )
            break

    for match in MINI_START.finditer(text):
        run = _b58_run(text, match.start(), 30)
        for size in range(min(len(run), 30), 21, -1):
            token = run[:size]
            mini = decode_mini(token)
            if mini is None:
                continue
            add("mini", token, match.start(), {"priv_hex": mini.hex()})
            break

    for match in B58_TOKEN.finditer(text):
        token = match.group()
        if token.startswith(XKEY_PREFIXES) or decode_wif(token) or decode_mini(token):
            continue
        try:
            from bip_utils import Base58Decoder

            raw = Base58Decoder.Decode(token)
        except Exception:
            raw = b""
        if len(raw) == 64:
            decoded = decode_sol_keypair(raw)
            if decoded is not None:
                seed, address = decoded
                add("sol_keypair", token, match.start(), {"seed_hex": seed.hex(), "address": address})
        elif len(raw) == 32 and SOL_POS.search(_window(text, match.start(), match.end())):
            address = decode_sol_seed(raw)
            if address:
                add(
                    "sol_keypair",
                    token,
                    match.start(),
                    {"seed_hex": raw.hex(), "address": address, "seed_only": True},
                )

    for match in HEX_TOKEN.finditer(text):
        has_0x = match.group(1) is not None
        body = match.group(2).lower()
        raw = bytes.fromhex(body)
        if not valid_scalar(raw):
            continue
        if not _consider_hex(body, has_0x, text, match.start(), match.end(), line_count):
            continue
        secret = ("0x" + body) if has_0x else body
        add("eth_key", secret, match.start(), {"priv_hex": body})

    for match in SOL_ARRAY.finditer(text):
        values = _ints(match.group())
        if values is None:
            continue
        decoded = decode_sol_keypair(bytes(values))
        if decoded is None:
            continue
        seed, address = decoded
        add("sol_keypair", seed.hex(), match.start(), {"seed_hex": seed.hex(), "address": address, "encoding": "json-array"})

    for match in SOL_SEED_ARRAY.finditer(text):
        if not SOL_POS.search(_window(text, match.start(), match.end(), before=60)):
            continue
        values = _ints(match.group())
        if values is None or len(values) != 32:
            continue
        seed = bytes(values)
        address = decode_sol_seed(seed)
        if address:
            add("sol_keypair", seed.hex(), match.start(), {"seed_hex": seed.hex(), "address": address, "seed_only": True})

    _extract_mnemonics(text, add)
    _extract_keystores(text, add)
    _extract_watch_addresses(text, add)
    _extract_json(text, add)
    return found


def _extract_mnemonics(text: str, add) -> None:
    tokens = [(m.group(0).lower(), m.start(), m.end()) for m in WORD.finditer(text)]
    count = len(tokens)
    index = 0
    while index < count:
        if tokens[index][0] not in WORDSET:
            index += 1
            continue
        matched = False
        for length in LENGTHS:
            if index + length > count:
                continue
            chunk = tokens[index : index + length]
            if any(word not in WORDSET for word, _, _ in chunk):
                continue
            phrase = " ".join(word for word, _, _ in chunk)
            if bip39_valid(phrase):
                start, end = chunk[0][1], chunk[-1][2]
                add(
                    "bip39",
                    phrase,
                    start,
                    {"passphrases": _passphrases(text, start, end), "words": length},
                )
                index += length
                matched = True
                break
            if length in (12, 24):
                kind = electrum_v2_type(phrase)
                if kind:
                    start = chunk[0][1]
                    add("electrum_v2", phrase, start, {"electrum_type": kind, "words": length})
                    index += length
                    matched = True
                    break
        if not matched:
            index += 1


def _extract_keystores(text: str, add) -> None:
    if "ciphertext" not in text.lower():
        return
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            obj, _consumed = decoder.raw_decode(text[match.start() :])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            _keystore_from_obj(obj, match.start(), add)


def _keystore_from_obj(obj: dict, index: int, add) -> None:
    crypto = obj.get("crypto") or obj.get("Crypto")
    if not isinstance(crypto, dict):
        return
    if "ciphertext" not in crypto:
        return
    address = obj.get("address") or ""
    if isinstance(address, str) and re.fullmatch(r"[0-9a-fA-F]{40}", address):
        address = "0x" + address.lower()
    else:
        address = ""
    cipher = str(crypto.get("ciphertext") or "")
    ident = hashlib_cipher(cipher, address)
    add(
        "keystore",
        ident,
        index,
        {"address": address, "kdf": str(crypto.get("kdf") or ""), "cipher": str(crypto.get("cipher") or "")},
    )


def hashlib_cipher(cipher: str, address: str) -> str:
    import hashlib

    return hashlib.sha256(f"{address}:{cipher}".encode()).hexdigest()[:32]


def _extract_watch_addresses(text: str, add) -> None:
    btc_kept = 0
    for match in BTC_ADDR.finditer(text):
        if btc_kept >= 12:
            break
        token = match.group()
        if not _btc_address_ok(token):
            continue
        network = "testnet" if token.startswith("tb1") else "mainnet"
        add("watch_address", token, match.start(), {"chain": "bitcoin", "network": network, "format": _btc_format(token)})
        btc_kept += 1
    eth_kept = 0
    for match in ETH_ADDR.finditer(text):
        if eth_kept >= 12:
            break
        token = match.group()
        # A 40-nibble address is also a prefix of a 64-nibble key; the regex boundary prevents that.
        checked = eth_address_valid(token)
        if checked is None:
            continue
        address, verification = checked
        window = _window(text, match.start(), match.end())
        if verification != "checksum_ok" and not re.search(r"(?i)ethereum|\beth\b|address|wallet", window):
            continue
        add("watch_address", address, match.start(), {"chain": "ethereum", "network": "mainnet", "format": "eip55", "verification": verification})
        eth_kept += 1


def _btc_format(address: str) -> str:
    if address.startswith(("bc1p", "tb1p")):
        return "p2tr"
    if address.startswith(("bc1", "tb1")):
        return "p2wpkh"
    if address.startswith("3"):
        return "p2sh"
    return "p2pkh"


def _btc_address_ok(address: str) -> bool:
    try:
        from bip_utils import Base58Decoder, SegwitBech32Decoder

        if address.startswith(("bc1", "tb1")):
            hrp = "tb" if address.startswith("tb1") else "bc"
            _version, program = SegwitBech32Decoder.Decode(hrp, address)
            return len(program) in (20, 32)
        raw = Base58Decoder.CheckDecode(address)
        return len(raw) == 21 and raw[0] in (0x00, 0x05, 0x6F, 0xC4)
    except Exception:
        return False


def _extract_json(text: str, add) -> None:
    stripped = text.lstrip()
    if not stripped.startswith(("{", "[")):
        return
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return
    _walk_json(obj, add, text)


def _walk_json(obj: Any, add, text: str, key_name: str = "") -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            _walk_json(value, add, text, str(key))
        return
    if isinstance(obj, list):
        if len(obj) in (32, 64) and all(isinstance(n, int) and 0 <= n <= 255 for n in obj):
            blob = bytes(obj)
            if len(blob) == 64:
                decoded = decode_sol_keypair(blob)
                if decoded:
                    seed, address = decoded
                    add("sol_keypair", seed.hex(), 0, {"seed_hex": seed.hex(), "address": address, "encoding": "json-array"})
            elif SOL_POS.search(key_name):
                address = decode_sol_seed(blob)
                if address:
                    add("sol_keypair", blob.hex(), 0, {"seed_hex": blob.hex(), "address": address, "seed_only": True})
        for item in obj:
            _walk_json(item, add, text, key_name)
        return
    if isinstance(obj, str) and re.search(r"(?i)private|secret|priv", key_name):
        body = obj.strip()
        hexbody = body.removeprefix("0x")
        if re.fullmatch(r"[0-9a-fA-F]{64}", hexbody):
            raw = bytes.fromhex(hexbody)
            if valid_scalar(raw):
                add("eth_key", body, 0, {"priv_hex": hexbody.lower()})
        else:
            wif = decode_wif(body)
            if wif:
                raw, compressed, network = wif
                add("wif", body, 0, {"priv_hex": raw.hex(), "compressed": compressed, "network": network})
            else:
                try:
                    from bip_utils import Base58Decoder

                    raw = Base58Decoder.Decode(body)
                except Exception:
                    raw = b""
                if len(raw) == 64 and decode_sol_keypair(raw):
                    seed, address = decode_sol_keypair(raw) or (b"", "")
                    add("sol_keypair", body, 0, {"seed_hex": seed.hex(), "address": address})
