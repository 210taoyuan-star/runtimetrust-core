#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

echo "=============================================="
echo "RUNTIMETRUST Demo Edition — Installer"
echo "=============================================="

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found"
  exit 1
fi

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m py_compile runtime_demo.py
python test_demo.py

echo
echo "RuntimeTrust Core         PASS"
echo "Receipt Signing           PASS"
echo "Offline Verifier          PASS"
echo "Virtual KMS Demo          PASS"
echo "Traffic-Light UI          READY"
echo
echo "RUNTIMETRUST DEMO READY"
echo "Run ./RUN_DEMO.command"
