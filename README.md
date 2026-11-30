# MegCRWL

Local-first cryptocurrency backup scanner for Linux (Debian, Kali, Ubuntu).

```
        ____
   ____/    \____
  /  MEGALODON   \
  \   MEGCRWL    /
   \____________/
```

It scans files for wallet secrets, derives public addresses, and can optionally look up balances. Private keys never leave the machine. There is no signing and no broadcasting.

Finds and checks:

- Bitcoin WIF and mini keys
- BIP39 mnemonics (12/15/18/21/24) and optional passphrases
- Electrum v2 seeds
- Ethereum hex private keys and keystores (keystore passwords are not cracked)
- Solana keypairs and seeds
- BIP32/49/84/86 extended keys (`xprv`, `yprv`, `zprv`, and public counterparts)
- Watch-only addresses already written in the backup

Derivation covers BTC (legacy, nested SegWit, native SegWit, Taproot), ETH, and SOL.

## Install

```bash
git clone https://github.com/wickscope/megcrwl.git
cd megcrwl
chmod +x install.sh
./install.sh
```

Debian / Kali, if `venv` is missing:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip python3-full
./install.sh
```

Python 3.10+ is required. `install.sh` creates `.venv`, installs `bip_utils`, runs the test suite, and smoke-scans `sample-backups/`.

## Use

```bash
source .venv/bin/activate

# recommended first run — no network
python megcrwl.py scan /path/to/backups/ --offline

# print secrets in the terminal
python megcrwl.py scan /path/to/backups/ --offline --show-secrets

# also query public balances (addresses only)
python megcrwl.py scan /path/to/backups/

# JSON report, file mode 0600
python megcrwl.py scan /path/to/backups/ --offline --format json --json report.json
```

Useful flags: `--deep`, `--address-count N`, `--max-file-mb N`, `--balance-limit N`, `--redact`.

## Tests

```bash
source .venv/bin/activate
python -m pytest tests -q
```

`sample-backups/` holds public test vectors (BIP39 abandon, Bitcoin wiki WIF, go-ethereum example key). They are not personal wallets.
