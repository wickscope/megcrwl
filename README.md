# MegCRWL (Megalodon)

Local-first cryptocurrency backup recovery scanner for Linux / Kali / Debian.

Scans files for WIF, BIP39, ETH/SOL keys, extended keys, keystores. Derives BTC/ETH/SOL addresses. Optional public-address balance checks. Secrets never leave the machine unless you enable balances (and then only public addresses are queried). No signing.

## Quick install (git)

```bash
git clone https://github.com/wickscope/megcrwl.git
cd megcrwl
./install.sh
```

Then:

```bash
source .venv/bin/activate
python megcrwl.py scan sample-backups/ --offline
python megcrwl.py scan /path/to/your/backups/ --offline --show-secrets
```

## Requirements

- Python 3.10+
- On Debian/Kali/Ubuntu: `sudo apt install -y python3 python3-venv python3-pip build-essential`

## Security

- Offline by default when you pass `--offline`
- Network mode only queries public addresses
- Reports written mode 0600
- No private keys or seeds are sent to any network service

## License

MIT
