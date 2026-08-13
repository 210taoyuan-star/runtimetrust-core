#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo "Demo not installed. Run ./INSTALL_DEMO.command first."
  exit 1
fi

source .venv/bin/activate

( sleep 1.2; open "http://127.0.0.1:8765" ) &
exec python runtime_demo.py
