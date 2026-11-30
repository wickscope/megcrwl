#!/usr/bin/env bash
# MegCRWL (Megalodon) — Debian / Kali / Ubuntu one-shot install
# Do NOT use the incomplete GitHub skeleton. Use this package only.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

die() { echo "ERROR: $*" >&2; exit 1; }

echo "==> MegCRWL (Megalodon) installer"
echo "    Working directory: $ROOT"
echo

# --- Python presence ---
if ! command -v python3 >/dev/null 2>&1; then
  die "python3 not found.
On Debian/Kali/Ubuntu run:
  sudo apt update
  sudo apt install -y python3 python3-venv python3-pip"
fi

PYVER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PY_MAJOR=$(python3 -c 'import sys; print(sys.version_info.major)')
PY_MINOR=$(python3 -c 'import sys; print(sys.version_info.minor)')
echo "    Found Python $PYVER"

if [[ "$PY_MAJOR" -lt 3 ]] || [[ "$PY_MINOR" -lt 10 ]]; then
  die "Python 3.10+ required (found $PYVER)"
fi

# --- Ensure venv module works ---
if ! python3 -c "import venv" 2>/dev/null; then
  die "python3 venv module missing.
Install it with:
  sudo apt update
  sudo apt install -y python3-venv python3-pip"
fi

# --- Create / recreate venv ---
if [[ -d .venv ]]; then
  echo "==> Removing old .venv"
  rm -rf .venv
fi

echo "==> Creating virtualenv at $ROOT/.venv"
if ! python3 -m venv .venv; then
  die "python3 -m venv failed.
On Debian this usually means the ensurepip package is missing. Run:
  sudo apt update
  sudo apt install -y python3-venv python3-pip python3-full
Then re-run:  ./install.sh"
fi

# shellcheck disable=SC1091
source .venv/bin/activate

# Confirm we are inside the venv
if [[ -z "${VIRTUAL_ENV:-}" ]]; then
  die "Failed to activate virtualenv"
fi
echo "    Activated: $VIRTUAL_ENV"

# --- pip bootstrap (handles broken ensurepip on some Debian images) ---
echo "==> Ensuring pip works"
if ! python -m pip --version >/dev/null 2>&1; then
  echo "    pip missing inside venv — bootstrapping with ensurepip / get-pip"
  python -m ensurepip --upgrade 2>/dev/null || true
  if ! python -m pip --version >/dev/null 2>&1; then
    curl -fsSL https://bootstrap.pypa.io/get-pip.py -o /tmp/get-pip-megcrwl.py
    python /tmp/get-pip-megcrwl.py
    rm -f /tmp/get-pip-megcrwl.py
  fi
fi

python -m pip install --upgrade pip setuptools wheel

# --- Dependencies ---
echo "==> Installing Python dependencies"
if ! python -m pip install -r requirements.txt; then
  die "pip install failed.
Common fix on Debian:
  sudo apt install -y build-essential python3-dev
Then re-run:  ./install.sh"
fi

# --- Expand packed modules ---
echo "==> Expanding packed scanner modules"
python -c "from megcrwl._expand import expand; expand()"

# --- Sanity import ---
echo "==> Verifying imports"
python -c "from bip_utils import Bip39MnemonicValidator; from megcrwl.cli import main; print('    imports OK')"

# --- Tests ---
echo "==> Running tests"
if ! python -m pytest tests -q; then
  die "Tests failed. Please report the full output."
fi

# --- Smoke scan ---
echo "==> Smoke-scan sample-backups (offline)"
python megcrwl.py scan sample-backups/ --offline >/dev/null
echo "    sample scan OK"

cat <<'MSG'

============================================================
  MegCRWL (Megalodon) is installed and working.
============================================================

Activate in every new shell:
  source .venv/bin/activate

Scan your own backups (recommended first — offline):
  python megcrwl.py scan /path/to/your/backups/ --offline

Show secrets in the report:
  python megcrwl.py scan /path/to/your/backups/ --offline --show-secrets

With balance checks on public addresses only:
  python megcrwl.py scan /path/to/your/backups/

JSON report (file mode 0600):
  python megcrwl.py scan /path/to/your/backups/ --format json --json report.json

Secrets never leave this machine unless you enable balances
(and then only derived public addresses are queried).
No signing or broadcasting code is present.
MSG
