#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
  echo "Python 3 is required. Example: sudo apt install python3 python3-venv" >&2
  exit 1
fi

# A Windows-created .venv can be visible when this project is opened from WSL.
# Keep it intact and use a separate environment for Unix in that case.
VENV_DIR=".venv"
if [ -d "$VENV_DIR" ] && [ ! -x "$VENV_DIR/bin/python" ]; then
  VENV_DIR=".venv-unix"
fi
VENV_PY="$VENV_DIR/bin/python"

if [ ! -x "$VENV_PY" ]; then
  echo "First run: creating virtual environment..."
  if ! "$PY" -m venv "$VENV_DIR"; then
    echo "Could not create a venv. Example: sudo apt install python3-venv" >&2
    exit 1
  fi
fi

if ! "$VENV_PY" -c "import cryptography" 2>/dev/null; then
  echo "Installing dependencies..."
  if ! "$VENV_PY" -m pip install --quiet -r requirements.txt; then
    echo "Could not install cryptography. Password encryption will be unavailable." >&2
  fi
fi

exec "$VENV_PY" ssh_backup.py "$@"
