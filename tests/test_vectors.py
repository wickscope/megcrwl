"""Known-answer tests for validation and derivation."""

from __future__ import annotations

from megcrwl.derive import (
    addresses_from_electrum,
    addresses_from_mnemonic,
    addresses_from_secp256k1,
    addresses_from_xkey,
    bip39_valid,
    decode_mini,
    decode_sol_keypair,
    decode_wif,
    electrum_v2_type,
)
from megcrwl.extract import extract_candidates

ABANDON = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)
WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
ETH = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
MINI = "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy"
ELECTRUM = "render nest divide load rely rabbit october rigid creek panic foot lava"
XPRV = (
    "xprv9xpXFhFpqdQK3TmytPBqXtGSwS3DLjojFhTGht8gwAAii8py5X6pxeBnQ6ehJiyJ"
    "6nDjWGJfZ95WxByFXVkDxHXrqu53WCRGypk2ttuqncb"
)
ZPUB = (
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtf"
    "SdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
)


def test_bip39_abandon_addresses():
    assert bip39_valid(ABANDON)
    assert not bip39_valid(" ".join(["abandon"] * 12))
    hits, _wallets, _notes = addresses_from_mnemonic(ABANDON, [], count=1, deep=False)
    by_path = {hit.path: hit.address for hit in hits if hit.passphrase == ""}
    assert by_path["m/44'/0'/0'/0/0"] == "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
    assert by_path["m/49'/0'/0'/0/0"] == "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"
    assert by_path["m/84'/0'/0'/0/0"] == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    assert by_path["m/86'/0'/0'/0/0"] == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    assert by_path["m/44'/60'/0'/0/0"] == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    assert by_path["m/44'/501'/0'/0'"] == "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"


def test_wif_mini_and_eth_key():
    decoded = decode_wif(WIF)
    assert decoded is not None
    raw, compressed, network = decoded
    assert compressed is False and network == "mainnet"
    assert raw.hex() == "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d"
    hits = addresses_from_secp256k1(raw, compressed=False, path="wif")
    assert any(hit.address == "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S" and hit.format == "p2pkh" for hit in hits)
    assert not any(hit.format == "p2wpkh" for hit in hits)

    assert decode_wif(WIF[:-1] + ("K" if WIF[-1] != "K" else "L")) is None
    mini = decode_mini(MINI)
    assert mini is not None
    uncompressed = addresses_from_secp256k1(mini, compressed=False, path="mini", formats=("p2pkh",), include_eth=False)
    assert uncompressed[0].address == "1CciesT23BNionJeXrbxmjc7ywfiyM4oLW"

    eth_hits = addresses_from_secp256k1(bytes.fromhex(ETH), compressed=True, path="hex")
    assert any(hit.chain == "ethereum" and hit.address == "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23" for hit in eth_hits)
    assert any(hit.chain == "bitcoin" and hit.format == "p2wpkh" for hit in eth_hits)


def test_extended_keys_match_bip_paths():
    derived = addresses_from_xkey(XPRV, count=1, deep=False)
    assert derived is not None
    hits, _wallets, _notes, meta = derived
    assert meta["private"] is True and meta["depth"] == 3
    assert any(hit.address == "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA" for hit in hits)

    public = addresses_from_xkey(ZPUB, count=1, deep=False)
    assert public is not None
    hits, _wallets, notes, meta = public
    assert meta["private"] is False and meta["script"] == "p2wpkh"
    assert any(hit.address == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" for hit in hits)
    assert any("Public extended key" in note for note in notes)


def test_solana_keypair_roundtrip():
    raw = bytes.fromhex("11" * 32)
    from bip_utils import Ed25519PrivateKey

    pub = Ed25519PrivateKey.FromBytes(raw).PublicKey().RawCompressed().ToBytes()
    pub = pub[1:] if len(pub) == 33 else pub
    decoded = decode_sol_keypair(raw + pub)
    assert decoded is not None
    _seed, address = decoded
    assert address == "F25s3DdjXdCxYBhh2z8FBusVEMT4b9bGNFVKJi3wFoF4"
    assert decode_sol_keypair(raw + b"\x00" * 32) is None


def test_electrum_v2_not_confused_with_garbage():
    assert electrum_v2_type(ELECTRUM) == "standard"
    hits, _wallets, _notes = addresses_from_electrum(ELECTRUM, "standard", count=1)
    assert hits[0].address == "11NEuhRJ6CMyc3PNzWaLEZZWaZVuF6aPp"
    assert electrum_v2_type("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about") is None


def test_extractor_rejects_unlabeled_hashes_and_bad_phrases():
    text = "\n".join(
        [
            "txid: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTK",
            f"private_key=0x{ETH}",
            ELECTRUM,
        ]
    )
    kinds = {item.kind for item in extract_candidates(text)}
    assert "eth_key" in kinds
    assert "electrum_v2" in kinds or "bip39" in kinds
    assert "wif" not in kinds
    secrets = {item.secret for item in extract_candidates(text)}
    assert not any(secret.startswith("0123456789abcdef") for secret in secrets)
