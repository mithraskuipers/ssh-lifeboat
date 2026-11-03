#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
  echo "Python 3 is required. Example: sudo apt install python3 python3-venv"
  exit 1
fi

if [ ! -x .venv/bin/python ]; then
  echo "First run: creating virtual environment..."
  rm -rf .venv
  "$PY" -m venv .venv || { rm -rf .venv; echo "Could not create a venv. Example: sudo apt install python3-venv"; exit 1; }
fi

if ! .venv/bin/python -c "import cryptography" 2>/dev/null; then
  echo "Installing dependencies..."
  .venv/bin/python -m pip install --quiet -r requirements.txt || echo "Could not install cryptography. Password encryption will be unavailable."
fi

exec .venv/bin/python ssh_backup.py "$@"
