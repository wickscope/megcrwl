#!/usr/bin/env bash
# MegCRWL — Debian / Kali / Ubuntu install. No packed modules. Source is the .py files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

die() { echo "ERROR: $*" >&2; exit 1; }

echo "==> MegCRWL installer"
echo "    $ROOT"
echo

command -v python3 >/dev/null 2>&1 || die "python3 not found.
  sudo apt update
  sudo apt install -y python3 python3-venv python3-pip"

PYVER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "    Python $PYVER"
python3 - << 'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit(f"Python 3.10+ required, found {sys.version.split()[0]}")
PY

python3 -c "import venv" 2>/dev/null || die "python3 venv module missing.
  sudo apt update
  sudo apt install -y python3-venv python3-pip"

echo "==> Checking source files"
python3 - << 'PY'
import pathlib, py_compile, sys
root = pathlib.Path(".")
needed = [
    "megcrwl/__init__.py",
    "megcrwl/__main__.py",
    "megcrwl/balance.py",
    "megcrwl/cli.py",
    "megcrwl/derive.py",
    "megcrwl/extract.py",
    "megcrwl/models.py",
    "megcrwl/report.py",
    "megcrwl/scan.py",
    "megcrwl/words.py",
    "megcrwl.py",
    "requirements.txt",
]
missing = [p for p in needed if not (root / p).is_file()]
if missing:
    print("missing:", ", ".join(missing), file=sys.stderr)
    raise SystemExit(1)
for path in root.joinpath("megcrwl").glob("*.py"):
    py_compile.compile(str(path), doraise=True)
py_compile.compile("megcrwl.py", doraise=True)
print("    source compiles")
PY

if [[ -d .venv ]]; then
  echo "==> Removing old .venv"
  rm -rf .venv
fi

echo "==> Creating virtualenv"
if ! python3 -m venv .venv; then
  die "python3 -m venv failed.
  sudo apt update
  sudo apt install -y python3-venv python3-pip python3-full
Then re-run:  ./install.sh"
fi

# shellcheck disable=SC1091
source .venv/bin/activate
[[ -n "${VIRTUAL_ENV:-}" ]] || die "Failed to activate virtualenv"
echo "    Activated: $VIRTUAL_ENV"

echo "==> Ensuring pip"
if ! python -m pip --version >/dev/null 2>&1; then
  python -m ensurepip --upgrade 2>/dev/null || true
  if ! python -m pip --version >/dev/null 2>&1; then
    curl -fsSL https://bootstrap.pypa.io/get-pip.py -o /tmp/get-pip-megcrwl.py
    python /tmp/get-pip-megcrwl.py
    rm -f /tmp/get-pip-megcrwl.py
  fi
fi
python -m pip install --upgrade pip setuptools wheel

echo "==> Installing dependencies"
if ! python -m pip install -r requirements.txt; then
  die "pip install failed.
  sudo apt install -y build-essential python3-dev
Then re-run:  ./install.sh"
fi

echo "==> Verifying imports"
python - << 'PY'
from bip_utils import Bip39MnemonicValidator
from megcrwl.balance import lookup_one
from megcrwl.cli import main
from megcrwl.derive import addresses_from_mnemonic
from megcrwl.extract import extract_candidates
from megcrwl.scan import scan_path
print("    imports OK")
PY

echo "==> Running tests"
python -m pytest tests -q

echo "==> Smoke scan (offline)"
python megcrwl.py scan sample-backups/ --offline >/dev/null
echo "    sample scan OK"

cat << 'MSG'

============================================================
  MegCRWL is installed.
============================================================

  source .venv/bin/activate
  python megcrwl.py scan /path/to/backups/ --offline
  python megcrwl.py scan /path/to/backups/ --offline --show-secrets
  python megcrwl.py scan /path/to/backups/ --format json --json report.json

Secrets stay on this machine. Omit --offline only to query public
addresses. MegCRWL never signs or broadcasts.
MSG
