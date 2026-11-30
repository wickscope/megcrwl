"""Validate secrets and derive public addresses. No network and no signing."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from bip_utils import (
    Base58Decoder,
    Base58Encoder,
    Bip32KeyIndex,
    Bip32Slip10Secp256k1,
    Bip39Languages,
    Bip39MnemonicValidator,
    Bip39SeedGenerator,
    Bip44,
    Bip44Changes,
    Bip44Coins,
    Bip49,
    Bip49Coins,
    Bip84,
    Bip84Coins,
    Bip86,
    Bip86Coins,
    ElectrumV2Languages,
    ElectrumV2MnemonicTypes,
    ElectrumV2MnemonicValidator,
    ElectrumV2SeedGenerator,
    ElectrumV2Segwit,
    ElectrumV2Standard,
    EthAddrEncoder,
    Hash160,
    P2PKHAddrEncoder,
    P2PKHPubKeyModes,
    P2TRAddrEncoder,
    P2WPKHAddrEncoder,
    Secp256k1PrivateKey,
    SolAddrEncoder,
    WifDecoder,
)

from megcrwl.models import AddressHit

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# SLIP-132 version bytes. Parsing normalizes them onto BIP32 xprv/xpub.
XKEY_META: dict[str, tuple[str, bool, str, str]] = {
    # prefix: (version hex, is_private, script, network)
    "xprv": ("0488ade4", True, "p2pkh", "mainnet"),
    "xpub": ("0488b21e", False, "p2pkh", "mainnet"),
    "yprv": ("049d7878", True, "p2sh-p2wpkh", "mainnet"),
    "ypub": ("049d7cb2", False, "p2sh-p2wpkh", "mainnet"),
    "zprv": ("04b2430c", True, "p2wpkh", "mainnet"),
    "zpub": ("04b24746", False, "p2wpkh", "mainnet"),
    "tprv": ("04358394", True, "p2pkh", "testnet"),
    "tpub": ("043587cf", False, "p2pkh", "testnet"),
    "uprv": ("044a4e28", True, "p2sh-p2wpkh", "testnet"),
    "upub": ("044a5262", False, "p2sh-p2wpkh", "testnet"),
    "vprv": ("045f18bc", True, "p2wpkh", "testnet"),
    "vpub": ("045f1cf6", False, "p2wpkh", "testnet"),
}

WALLET_HINTS = {
    "p2pkh": "BIP44 legacy — Bitcoin Core, Electrum, Trezor",
    "p2sh-p2wpkh": "BIP49 nested SegWit — Ledger, Trezor, Electrum",
    "p2wpkh": "BIP84 native SegWit — Sparrow, BlueWallet, Specter",
    "p2tr": "BIP86 Taproot — Sparrow, Bitcoin Core 24+",
    "eip55": "Ethereum account — MetaMask, Rabby, Frame, geth",
    "ed25519": "Solana BIP44 — Phantom, Solflare, Backpack",
    "electrum-standard": "Electrum legacy standard (m/0/i)",
    "electrum-segwit": "Electrum native SegWit (m/0'/0/i)",
    "wif": "WIF import — Electrum, Bitcoin Core, Sparrow",
    "mini": "Mini private key — Casascius and early paper wallets",
    "keystore": "Ethereum UTC/JSON keystore — geth, MyEtherWallet",
}

_BIP39 = Bip39MnemonicValidator(Bip39Languages.ENGLISH)
_ELECTRUM = {
    "segwit": ElectrumV2MnemonicValidator(ElectrumV2MnemonicTypes.SEGWIT, ElectrumV2Languages.ENGLISH),
    "standard": ElectrumV2MnemonicValidator(ElectrumV2MnemonicTypes.STANDARD, ElectrumV2Languages.ENGLISH),
    "segwit_2fa": ElectrumV2MnemonicValidator(ElectrumV2MnemonicTypes.SEGWIT_2FA, ElectrumV2Languages.ENGLISH),
    "standard_2fa": ElectrumV2MnemonicValidator(
        ElectrumV2MnemonicTypes.STANDARD_2FA, ElectrumV2Languages.ENGLISH
    ),
}


def fingerprint(*parts: bytes) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
        digest.update(b"\x00")
    return digest.hexdigest()[:24]


def redact(kind: str, secret: str) -> str:
    if not secret:
        return "encrypted — no plaintext key"
    if kind in {"bip39", "electrum_v2"}:
        words = secret.split()
        if len(words) <= 2:
            return f"{words[0][:1]}… ({len(words)} words)"
        return f"{words[0]} … {words[-1]} ({len(words)} words)"
    if len(secret) <= 10:
        return "•" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"


def valid_scalar(raw: bytes) -> bool:
    if len(raw) != 32:
        return False
    value = int.from_bytes(raw, "big")
    return 1 <= value < SECP256K1_N


def bip39_valid(phrase: str) -> bool:
    try:
        return bool(_BIP39.IsValid(phrase))
    except Exception:
        return False


def electrum_v2_type(phrase: str) -> str | None:
    for name, validator in _ELECTRUM.items():
        try:
            if validator.IsValid(phrase):
                return name
        except Exception:
            continue
    return None


def _btc_version(network: str) -> tuple[bytes, bytes, str]:
    if network == "testnet":
        return b"\x6f", b"\xc4", "tb"
    return b"\x00", b"\x05", "bc"


def _hit(
    chain: str,
    network: str,
    fmt: str,
    path: str,
    address: str,
    passphrase: str = "",
) -> AddressHit:
    return AddressHit(
        chain=chain,
        network=network,
        format=fmt,
        path=path,
        address=address,
        passphrase=passphrase,
    )


def addresses_from_secp256k1(
    raw: bytes,
    *,
    compressed: bool,
    network: str = "mainnet",
    path: str = "m",
    formats: tuple[str, ...] | None = None,
    include_eth: bool = True,
    passphrase: str = "",
) -> list[AddressHit]:
    if not valid_scalar(raw):
        return []
    priv = Secp256k1PrivateKey.FromBytes(raw)
    pub = priv.PublicKey()
    p2pkh_ver, p2sh_ver, hrp = _btc_version(network)
    wanted = formats or (
        ("p2pkh",) if not compressed else ("p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr")
    )
    mode = P2PKHPubKeyModes.COMPRESSED if compressed else P2PKHPubKeyModes.UNCOMPRESSED
    hits: list[AddressHit] = []
    if "p2pkh" in wanted:
        hits.append(
            _hit(
                "bitcoin",
                network,
                "p2pkh",
                path,
                P2PKHAddrEncoder.EncodeKey(pub, net_ver=p2pkh_ver, pub_key_mode=mode),
                passphrase,
            )
        )
    if compressed and "p2wpkh" in wanted:
        hits.append(
            _hit(
                "bitcoin",
                network,
                "p2wpkh",
                path,
                P2WPKHAddrEncoder.EncodeKey(pub, hrp=hrp),
                passphrase,
            )
        )
    if compressed and "p2sh-p2wpkh" in wanted:
        redeem = b"\x00\x14" + Hash160.QuickDigest(pub.RawCompressed().ToBytes())
        nested = Base58Encoder.CheckEncode(p2sh_ver + Hash160.QuickDigest(redeem))
        hits.append(_hit("bitcoin", network, "p2sh-p2wpkh", path, nested, passphrase))
    if compressed and "p2tr" in wanted:
        hits.append(
            _hit(
                "bitcoin",
                network,
                "p2tr",
                path,
                P2TRAddrEncoder.EncodeKey(pub, hrp=hrp),
                passphrase,
            )
        )
    if include_eth and network == "mainnet":
        hits.append(
            _hit(
                "ethereum",
                "mainnet",
                "eip55",
                path if path != "m" else "secp256k1",
                EthAddrEncoder.EncodeKey(pub),
                passphrase,
            )
        )
    return hits


def decode_wif(token: str) -> tuple[bytes, bool, str] | None:
    for version, network in ((b"\x80", "mainnet"), (b"\xef", "testnet")):
        try:
            raw, mode = WifDecoder.Decode(token, net_ver=version)
        except Exception:
            continue
        if not valid_scalar(raw):
            return None
        compressed = mode == P2PKHPubKeyModes.COMPRESSED
        return raw, compressed, network
    return None


def decode_mini(token: str) -> bytes | None:
    if not token.startswith("S") or not 22 <= len(token) <= 30:
        return None
    check = hashlib.sha256((token + "?").encode()).digest()
    if check[0] != 0x00:
        return None
    raw = hashlib.sha256(token.encode()).digest()
    if not valid_scalar(raw):
        return None
    return raw


def decode_sol_keypair(blob: bytes) -> tuple[bytes, str] | None:
    """Return (seed32, address) when a 64-byte secret key matches its public half."""
    if len(blob) != 64:
        return None
    seed, pub = blob[:32], blob[32:]
    try:
        from bip_utils import Ed25519PrivateKey

        derived = Ed25519PrivateKey.FromBytes(seed).PublicKey().RawCompressed().ToBytes()
    except Exception:
        return None
    raw_pub = derived[1:] if len(derived) == 33 and derived[0] == 0 else derived
    if raw_pub != pub:
        return None
    try:
        address = SolAddrEncoder.EncodeKey(Ed25519PrivateKey.FromBytes(seed).PublicKey())
    except Exception:
        address = Base58Encoder.Encode(pub)
    return seed, address


def decode_sol_seed(seed: bytes) -> str | None:
    if len(seed) != 32:
        return None
    try:
        from bip_utils import Ed25519PrivateKey

        return SolAddrEncoder.EncodeKey(Ed25519PrivateKey.FromBytes(seed).PublicKey())
    except Exception:
        return None


def _range(count: int) -> range:
    return range(max(1, min(count, 20)))


def addresses_from_mnemonic(
    phrase: str,
    passphrases: list[str],
    *,
    count: int,
    deep: bool,
) -> tuple[list[AddressHit], list[str], list[str]]:
    """BIP39 phrase → BTC, ETH, and SOL addresses. Returns hits, wallets, notes."""
    phrases = [""]
    for extra in passphrases:
        if extra and extra not in phrases:
            phrases.append(extra)
    phrases = phrases[:3]
    hits: list[AddressHit] = []
    notes: list[str] = []
    if len(passphrases) > 2:
        notes.append("More than two labeled passphrases were nearby; only the first two were tried.")
    notes.append("BIP39 derivations use an empty passphrase unless a labeled passphrase was found beside the phrase.")

    indexes = _range(5 if deep else count)
    change_indexes = (0, 1) if deep else (0,)

    for passphrase in phrases:
        seed = Bip39SeedGenerator(phrase).Generate(passphrase)
        btc = Bip44.FromSeed(seed, Bip44Coins.BITCOIN)
        btc49 = Bip49.FromSeed(seed, Bip49Coins.BITCOIN)
        btc84 = Bip84.FromSeed(seed, Bip84Coins.BITCOIN)
        btc86 = Bip86.FromSeed(seed, Bip86Coins.BITCOIN)
        eth = Bip44.FromSeed(seed, Bip44Coins.ETHEREUM)
        sol = Bip44.FromSeed(seed, Bip44Coins.SOLANA)

        def take(ctx: Any, change: Bip44Changes, index: int) -> str:
            return (
                ctx.Purpose()
                .Coin()
                .Account(0)
                .Change(change)
                .AddressIndex(index)
                .PublicKey()
                .ToAddress()
            )

        for index in indexes:
            hits.append(
                _hit(
                    "bitcoin",
                    "mainnet",
                    "p2pkh",
                    f"m/44'/0'/0'/0/{index}",
                    take(btc, Bip44Changes.CHAIN_EXT, index),
                    passphrase,
                )
            )
            hits.append(
                _hit(
                    "bitcoin",
                    "mainnet",
                    "p2sh-p2wpkh",
                    f"m/49'/0'/0'/0/{index}",
                    take(btc49, Bip44Changes.CHAIN_EXT, index),
                    passphrase,
                )
            )
            hits.append(
                _hit(
                    "bitcoin",
                    "mainnet",
                    "p2wpkh",
                    f"m/84'/0'/0'/0/{index}",
                    take(btc84, Bip44Changes.CHAIN_EXT, index),
                    passphrase,
                )
            )
            hits.append(
                _hit(
                    "bitcoin",
                    "mainnet",
                    "p2tr",
                    f"m/86'/0'/0'/0/{index}",
                    take(btc86, Bip44Changes.CHAIN_EXT, index),
                    passphrase,
                )
            )
            hits.append(
                _hit(
                    "ethereum",
                    "mainnet",
                    "eip55",
                    f"m/44'/60'/0'/0/{index}",
                    take(eth, Bip44Changes.CHAIN_EXT, index),
                    passphrase,
                )
            )
        for index in change_indexes:
            hits.append(
                _hit(
                    "bitcoin",
                    "mainnet",
                    "p2pkh",
                    f"m/44'/0'/0'/1/{index}",
                    take(btc, Bip44Changes.CHAIN_INT, index),
                    passphrase,
                )
            )
            if deep:
                hits.append(
                    _hit(
                        "bitcoin",
                        "mainnet",
                        "p2wpkh",
                        f"m/84'/0'/0'/1/{index}",
                        take(btc84, Bip44Changes.CHAIN_INT, index),
                        passphrase,
                    )
                )
        ledger_n = 3 if deep else 1
        for account in range(ledger_n):
            address = (
                eth.Purpose()
                .Coin()
                .Account(account)
                .Change(Bip44Changes.CHAIN_EXT)
                .AddressIndex(0)
                .PublicKey()
                .ToAddress()
            )
            path = f"m/44'/60'/{account}'/0/0"
            if not any(h.address == address and h.path == path and h.passphrase == passphrase for h in hits):
                hits.append(_hit("ethereum", "mainnet", "eip55", path, address, passphrase))
        sol_accounts = 3 if deep else max(1, count)
        for account in range(sol_accounts):
            address = (
                sol.Purpose()
                .Coin()
                .Account(account)
                .Change(Bip44Changes.CHAIN_EXT)
                .PublicKey()
                .ToAddress()
            )
            hits.append(
                _hit(
                    "solana",
                    "mainnet",
                    "ed25519",
                    f"m/44'/501'/{account}'/0'",
                    address,
                    passphrase,
                )
            )

    wallets = [
        WALLET_HINTS["p2pkh"],
        WALLET_HINTS["p2sh-p2wpkh"],
        WALLET_HINTS["p2wpkh"],
        WALLET_HINTS["p2tr"],
        WALLET_HINTS["eip55"],
        WALLET_HINTS["ed25519"],
    ]
    return hits, wallets, notes


def addresses_from_electrum(
    phrase: str,
    kind: str,
    *,
    count: int,
) -> tuple[list[AddressHit], list[str], list[str]]:
    notes = [f"Electrum v2 {kind.replace('_', ' ')} seed."]
    if kind.endswith("2fa"):
        notes.append("Two-factor Electrum seeds need the cosigner extended public key before addresses can be derived.")
        return [], [WALLET_HINTS["electrum-standard"]], notes
    seed = ElectrumV2SeedGenerator(phrase, ElectrumV2Languages.ENGLISH).Generate("")
    wallet_cls = ElectrumV2Segwit if kind == "segwit" else ElectrumV2Standard
    wallet = wallet_cls.FromSeed(seed)
    fmt = "p2wpkh" if kind == "segwit" else "p2pkh"
    hint = WALLET_HINTS["electrum-segwit" if kind == "segwit" else "electrum-standard"]
    path_fmt = "m/0'/0/{i}" if kind == "segwit" else "m/0/{i}"
    hits = [
        _hit("bitcoin", "mainnet", fmt, path_fmt.format(i=i), wallet.GetAddress(0, i))
        for i in _range(count)
    ]
    return hits, [hint], notes


def _normalize_xkey(token: str) -> tuple[Any, bool, str, str, str] | None:
    prefix = token[:4]
    meta = XKEY_META.get(prefix)
    if meta is None:
        return None
    version, is_private, script, network = meta
    try:
        payload = bytearray(Base58Decoder.CheckDecode(token))
    except Exception:
        return None
    if len(payload) != 78 or payload[:4].hex() != version:
        return None
    payload[:4] = bytes.fromhex("0488ade4" if is_private else "0488b21e")
    try:
        node = Bip32Slip10Secp256k1.FromExtendedKey(Base58Encoder.CheckEncode(bytes(payload)))
    except Exception:
        return None
    return node, is_private, script, network, prefix


def xkey_identity(token: str) -> str | None:
    parsed = _normalize_xkey(token)
    if parsed is None:
        return None
    node, _priv, script, network, _prefix = parsed
    pub = node.PublicKey().RawCompressed().ToBytes()
    chain = node.ChainCode().ToBytes()
    depth = node.Depth().ToInt()
    return fingerprint(b"xkey", pub, chain, bytes([depth]), script.encode(), network.encode())


def _pub_from_node(node: Any) -> Any:
    return node.PublicKey().KeyObject()


def _encode_script(pub: Any, script: str, network: str) -> str | None:
    _p2pkh, p2sh, hrp = _btc_version(network)
    p2pkh_ver, p2sh_ver, hrp = _btc_version(network)
    try:
        if script == "p2pkh":
            return P2PKHAddrEncoder.EncodeKey(pub, net_ver=p2pkh_ver)
        if script == "p2wpkh":
            return P2WPKHAddrEncoder.EncodeKey(pub, hrp=hrp)
        if script == "p2sh-p2wpkh":
            redeem = b"\x00\x14" + Hash160.QuickDigest(pub.RawCompressed().ToBytes())
            return Base58Encoder.CheckEncode(p2sh_ver + Hash160.QuickDigest(redeem))
        if script == "p2tr":
            return P2TRAddrEncoder.EncodeKey(pub, hrp=hrp)
    except Exception:
        return None
    return None


def _child(node: Any, index: int, hardened: bool = False) -> Any:
    idx = Bip32KeyIndex.HardenIndex(index) if hardened else index
    return node.ChildKey(idx)


def addresses_from_xkey(
    token: str,
    *,
    count: int,
    deep: bool,
) -> tuple[list[AddressHit], list[str], list[str], dict[str, Any]] | None:
    parsed = _normalize_xkey(token)
    if parsed is None:
        return None
    node, is_private, script, network, prefix = parsed
    depth = node.Depth().ToInt()
    notes = [
        f"{prefix} extended {'private' if is_private else 'public'} key, depth {depth}, script {script}, {network}."
    ]
    if not is_private:
        notes.append("Public extended key only — addresses can be watched, the secret key is not in this backup.")
    hits: list[AddressHit] = []
    indexes = _range(5 if deep else count)

    def add_from(current: Any, path: str, script_name: str) -> None:
        address = _encode_script(_pub_from_node(current), script_name, network)
        if address:
            hits.append(_hit("bitcoin", network, script_name, path, address))

    if depth == 0 and is_private and network == "mainnet" and prefix == "xprv":
        notes.append("Master key: derived BIP44, BIP49, BIP84, BIP86 and Ethereum account paths.")
        seed_node = node
        specs = (
            ("m/44'/0'/0'/0", "p2pkh", False),
            ("m/49'/0'/0'/0", "p2sh-p2wpkh", False),
            ("m/84'/0'/0'/0", "p2wpkh", False),
            ("m/86'/0'/0'/0", "p2tr", False),
        )
        for base, script_name, _ in specs:
            try:
                cursor = seed_node
                for part in base.split("/")[1:]:
                    cursor = _child(cursor, int(part[:-1] if part.endswith("'") else part), part.endswith("'"))
                for index in indexes:
                    add_from(_child(cursor, index), f"{base}/{index}", script_name)
            except Exception:
                notes.append(f"Could not derive {base}.")
        try:
            for index in indexes:
                cursor = seed_node
                for part in ("44'", "60'", "0'", "0"):
                    cursor = _child(cursor, int(part[:-1]), True if part.endswith("'") else False)
                cursor = _child(cursor, index)
                pub = _pub_from_node(cursor)
                hits.append(
                    _hit("ethereum", "mainnet", "eip55", f"m/44'/60'/0'/0/{index}", EthAddrEncoder.EncodeKey(pub))
                )
        except Exception:
            notes.append("Could not derive Ethereum accounts from this master key.")
    elif depth >= 5:
        add_from(node, "(extended key)", script)
    else:
        # Account (3), change (4), or unusual depth: walk non-hardened children.
        # Depth 3 is the usual account key → external chain 0, then address index.
        try:
            if depth <= 3:
                external = _child(node, 0)
                for index in indexes:
                    add_from(_child(external, index), f"m/0/{index} relative", script)
                if deep:
                    change = _child(node, 1)
                    add_from(_child(change, 0), "m/1/0 relative", script)
            else:
                for index in indexes:
                    add_from(_child(node, index), f"m/{index} relative", script)
        except Exception:
            notes.append("Hardened derivation is required and this key cannot provide it.")

    wallets = [WALLET_HINTS.get(script, script)]
    if any(h.chain == "ethereum" for h in hits):
        wallets.append(WALLET_HINTS["eip55"])
    meta = {"private": is_private, "script": script, "network": network, "prefix": prefix, "depth": depth}
    return hits, wallets, notes, meta


def master_xprv_from_token(token: str) -> str | None:
    """Return the normalized identity material's public fingerprint companion, unused externally."""
    return xkey_identity(token)


_ETH_ADDR = re.compile(r"^(?:0x)?([0-9a-fA-F]{40})$")


def checksum_eth(address: str) -> str:
    body = address.lower().removeprefix("0x")
    try:
        from Crypto.Hash import keccak

        digest = keccak.new(digest_bits=256)
        digest.update(body.encode())
        hashed = digest.hexdigest()
    except Exception:
        return "0x" + body
    out = []
    for char, nibble in zip(body, hashed):
        out.append(char.upper() if int(nibble, 16) >= 8 else char)
    return "0x" + "".join(out)


def eth_address_valid(token: str) -> tuple[str, str] | None:
    """Return (checksum address, verification) or None."""
    match = _ETH_ADDR.match(token.strip())
    if not match:
        return None
    body = match.group(1)
    checksummed = checksum_eth(body)
    if body.lower() != body and body.upper() != body:
        if "0x" + body != checksummed and body != checksummed[2:]:
            return None
        return checksummed, "checksum_ok"
    return checksummed, "structurally_valid"


def sol_address_from_pubkey(raw: bytes) -> str | None:
    if len(raw) != 32:
        return None
    try:
        from bip_utils import Ed25519PublicKey

        if not Ed25519PublicKey.IsValidBytes(b"\x00" + raw) and not Ed25519PublicKey.IsValidBytes(raw):
            # Still a 32-byte base58 string; Solana addresses are not curve-checked by explorers
            # beyond length. Accept canonical 32-byte values.
            pass
    except Exception:
        pass
    return Base58Encoder.Encode(raw)
