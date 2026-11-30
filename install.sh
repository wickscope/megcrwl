#!/usr/bin/env bash
# MegCRWL Linux / Kali one-shot install
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required. On Debian/Kali: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
  exit 1
fi

echo "==> Creating virtualenv at $ROOT/.venv"
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "==> Installing dependencies"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo "==> Running tests"
python -m pytest tests -q

cat <<'EOF'

MegCRWL is ready.

Activate the environment (new shells):
  source .venv/bin/activate

Scan your own backup folder (offline = no network balance checks):
  python megcrwl.py scan ~/Documents/crypto-backups/ --offline

Scan and check public addresses for balances:
  python megcrwl.py scan ~/Documents/crypto-backups/

JSON report (secrets included, file mode 0600):
  python megcrwl.py scan ~/Documents/crypto-backups/ --format json --json report.json

Secrets stay on this machine. Only derived public addresses are sent to
explorers when balance checks are enabled. MegCRWL never signs or broadcasts
transactions.
EOF
