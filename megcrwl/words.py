"""BIP39 English word set, loaded once."""

from __future__ import annotations

import pathlib

import bip_utils

_PATH = pathlib.Path(bip_utils.__file__).parent / "bip" / "bip39" / "wordlist" / "english.txt"
WORDSET: frozenset[str] = frozenset(
    w.strip() for w in _PATH.read_text(encoding="utf-8").splitlines() if w.strip()
)
LENGTHS = (24, 21, 18, 15, 12)
