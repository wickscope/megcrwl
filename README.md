# MegCRWL

**Local-first cryptocurrency recovery scanner for Linux / Kali.**

Recursively scans TXT, JSON, CSV, LOG, and backup files for Bitcoin WIFs, BIP39
phrases, Ethereum keys, Solana keypairs, extended wallet keys, Electrum seeds,
mini keys, and Ethereum keystores. Derives public addresses, deduplicates
findings, and optionally checks BTC / ETH / SOL balances **using public
addresses only**.

Secrets never leave the machine. MegCRWL never signs or broadcasts transactions.

---

## Linux / Kali quick install

```bash
git clone https://github.com/wickscope/megcrwl.git
cd megcrwl
chmod +x install.sh
./install.sh
```

That creates a virtualenv, installs dependencies, and runs the test suite.

Activate later sessions:

```bash
source .venv/bin/activate
```

---

## Scan your own backups

Offline (no network):

```bash
python megcrwl.py scan ~/Documents/crypto-backups/ --offline
```

With public-address balance checks:

```bash
python megcrwl.py scan ~/Documents/crypto-backups/
```

JSON report (mode `0600`, includes secrets for recovery):

```bash
python megcrwl.py scan ~/Documents/crypto-backups/ --format json --json report.json
```

Show secrets in the terminal text report:

```bash
python megcrwl.py scan ~/Documents/crypto-backups/ --offline --show-secrets
```

Try the bundled public test vectors:

```bash
python megcrwl.py scan sample-backups/ --offline
```

---

## What it finds

| Kind | Examples |
|------|----------|
| BIP39 phrases | 12–24 word seeds, MetaMask / Sparrow / Ledger paths |
| Electrum v2 seeds | Standard and SegWit |
| Bitcoin WIF | Compressed and uncompressed |
| Mini private keys | Casascius-style |
| Ethereum private keys | Hex / `0x…` (labeled or small files) |
| Solana keypairs | JSON 64-byte arrays, base58 secrets |
| Extended keys | `xprv`/`xpub`, `yprv`/`ypub`, `zprv`/`zpub`, testnet variants |
| Keystores | UTC/JSON structure (password **not** tested, key **not** decrypted) |
| Watch-only addresses | Checksum-valid BTC / ETH addresses |

Derivation covers common paths: BIP44/49/84/86 (Bitcoin), BIP44 Ethereum
(MetaMask + Ledger Live), Solana BIP44 (`m/44'/501'/…`), and Electrum paths.

---

## Security model

1. Secrets stay in local process memory and optional local report files.
2. Balance APIs receive **only** derived public addresses.
3. No transaction construction, signing, or broadcasting code is present.
4. Text reports redact secrets unless you pass `--show-secrets`.

---

## Requirements

- Linux (Kali, Debian, Ubuntu, …)
- Python 3.10+
- Network only required for optional balance checks

Dependencies: `bip_utils` (cryptography), `pytest` (tests).

---

## Manual install (no install.sh)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests -q
python megcrwl.py scan sample-backups/ --offline
```

---

## License

MIT — see [LICENSE](LICENSE).
